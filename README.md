# agentfirewall

A deploy-time safety gate for AI-agent-authored infrastructure changes.

AI coding agents now commit directly to the files that control production:
Dockerfiles, Terraform, GitHub Actions workflows, Kubernetes manifests.
Nobody reviews those the way a senior engineer reviews application code, and
research keeps finding the same thing: AI-generated deployment configs carry
security issues more often than AI-generated application code does. The
tools that watch agents (tracing, evals, observability) show you what an
agent did *after* it did it. `agentfirewall` is a gate that runs *before*
merge — it scans the specific config files most likely to be agent-authored
and blocks the PR if something's wrong, the same way a linter blocks one
today.

This is Phase 1 of a two-phase plan: a narrow, fast-to-ship wedge first
(this tool), expanding later into a runtime layer that enforces agent
behavior live, not just at commit time.

## What it catches

| Rule | File type | Checks for |
|------|-----------|-------------|
| D001 | Dockerfile | container runs as root (no non-root `USER`) |
| D002 | Dockerfile | base image has no pinned tag/digest |
| D003 | Dockerfile | `curl \| bash` / `wget \| sh` remote-code execution |
| D004 | Dockerfile | credential baked into the image via `ENV`/`ARG` |
| T001 | Terraform | security group ingress open to `0.0.0.0/0` |
| T002 | Terraform | IAM policy granting `Action: *` + `Resource: *` |
| T003 | Terraform | database/storage marked `publicly_accessible = true` |
| T004 | Terraform | hardcoded credential or AWS key literal |
| T005 | Terraform | S3 bucket ACL allows public read/write |
| A001 | GitHub Actions | `pull_request_target` + checkout of the PR's own head ("pwn request") |
| A002 | GitHub Actions | `permissions: write-all` |
| A003 | GitHub Actions | `curl \| bash` in a CI step |
| A004 | GitHub Actions | untrusted PR/issue text interpolated directly into a `run:` step (script injection) |
| A005 | GitHub Actions | `pull_request_target`/`workflow_run` with no explicit `permissions:` block |
| K001 | Kubernetes | `privileged: true` |
| K002 | Kubernetes | `hostNetwork`/`hostPID: true` |
| K003 | Kubernetes | no container sets `resources.limits` |
| K004 | Kubernetes | container explicitly runs as UID 0 |
| S001 | any file | AWS access key or private key material committed |
| S002 | any file | other credential-looking literal assignment |

Each finding also carries a **provenance guess** (`agent-likely` /
`human-likely` / `unknown`) based on the git author/trailers of the commit
that last touched the file — informational, not a blocking signal on its
own, but it tells a reviewer where to look first.

## Install / build

```sh
go build -o agentfirewall ./cmd/agentfirewall
```

## Usage

```sh
agentfirewall scan .                                    # scan everything under the current dir
agentfirewall scan --diff=origin/main .                  # only files changed vs. a base ref (what CI should use)
agentfirewall scan --fail-on=critical .                  # only fail the check on CRITICAL findings
agentfirewall scan --format=json .                       # machine-readable output
agentfirewall scan --format=sarif . > results.sarif       # for GitHub code scanning annotations
```

Exit code is `0` if nothing at or above `--fail-on` was found, `1`
otherwise — wire it into CI as a required check and it blocks the merge.

### Sample output

```
CRITICAL A001  .github/workflows/ci.yml:11
         pull_request_target workflow checks out the PR's own head ref — a classic 'pwn request': forked-repo code runs with base-repo secrets
         fix: either use pull_request (not _target) for untrusted code, or never check out head.sha/head.ref inside a pull_request_target job

CRITICAL T001  infra/main.tf:8
         security group rule opens ingress to 0.0.0.0/0 (the entire internet)
         fix: scope cidr_blocks to known IP ranges, a VPN CIDR, or put the resource behind a load balancer/bastion instead

---
21 finding(s): 7 critical, 12 high, 2 medium, 0 low
```

## Validated against real code, not just fixtures

Unit tests only prove a tool catches the bugs its author already knew to
write fixtures for. To find out whether this actually works, I ran it
against a large real Go monorepo (not written for this tool) with real
Dockerfiles, a real docker-compose stack, and real CI workflows. That one
run found three real bugs in the scanner itself and several real,
previously-unnoticed issues in the target repo:

**Bugs the real run found (fixed, with regression tests):**
- CLI flags placed after the path (`agentfirewall scan . --format=json`,
  the way almost everyone types it) silently broke — Go's flag parser stops
  at the first non-flag argument. Fixed with an order-independent arg
  splitter (`cmd/agentfirewall/main_test.go`).
- The file walker crashed on a symlinked directory (`is a directory`) found
  in a vendored dependency. `filepath.Walk` reports symlinks via `Lstat`, so
  `IsDir()` was `false` for a real directory. Fixed by skipping symlinks
  (`internal/scan/collect_test.go`).
- Provenance lookups silently queried the *wrong git repository* whenever
  the scan target wasn't inside the process's own working directory —
  every finding came back `unknown` with no error. Fixed by running git
  with `-C` scoped to each file's own directory
  (`internal/provenance/provenance_test.go`).
- The generic secret rule (S002) flagged real source code constantly:
  `AccessToken: tr.AccessToken` (a field reference, not a literal),
  `secret: "OPENAI_API_KEY"` (the *name* of a secret, not its value), and
  `kcFormPasswordVisibilityIconShow=of-icon-eye` (a CSS class that happens
  to contain the word "Password"). Fixed by requiring literal secrets in
  real source code to be quoted (code can't hardcode a secret any other
  way), and capping how much identifier text can trail the keyword before
  `=` (`internal/scan/secrets_test.go`).

**Real, true-positive findings in the target repo**, confirmed by hand
against the actual source, not invented:
- Two real TLS private keys committed under `deployments/nginx/ssl/`.
- Five production Dockerfiles with no `USER` directive — confirmed by
  reading one end-to-end: it genuinely has no non-root user anywhere in the
  final stage.
- A hardcoded admin password and a hardcoded app secret in a
  `docker-compose.yml` used for self-hosted services.
- An unpinned `:latest`-equivalent base image and a `curl | bash` step in a
  sandbox Dockerfile.

That run went from 7,706 findings (97% noise, 94 seconds, silently wrong
provenance, one outright crash) to 26 findings that are either genuine or
easily explained, in about 3 seconds, once the real bugs it surfaced were
fixed.

### Second round: an independent open-source project (firecrawl)

Testing against your own code risks unconsciously tuning the tool to it. So
the next run was against [firecrawl](https://github.com/mendableai/firecrawl),
a real, widely-used open-source project this tool was never shown during
development. That run went 77 findings → 19 after fixing what it found:

- A placeholder convention the tool didn't recognize: `.env.example` and SDK
  docs use `your_google_api_key_here` / `fc-your-api-key` — a service name
  or vendor prefix spliced into the word "your", which the old exact-phrase
  check for `your_api_key_here` missed entirely. Fixed by matching on the
  word "your" itself — nobody's real secret starts with the literal word
  "your".
- Elixir source (`.ex`/`.exs`) wasn't in the "this is code, require quotes"
  list, so it was being scanned like a config file.
- A directory scan of `.` picked up a developer's local, gitignored `.env`
  file and flagged a value in it — a file that can never appear in a PR
  diff in the first place. Fixed by having directory scans skip anything
  `git check-ignore` reports as ignored.

**True positives confirmed in firecrawl's own repo:**
- 5 production Dockerfiles with no `USER` directive, same pattern as the
  first run.
- Firecrawl's own Helm chart ships `resources.enabled: false` by default —
  confirmed by reading `values.yaml` directly — and the "prod" overlay
  doesn't turn it back on either, so the documented production deployment
  path has no CPU/memory limits unless someone opts in.
- A CI workflow (`eval-prod.yml`) triggered by `workflow_run` with no
  explicit `permissions:` block, relying on the default token scope.

Remaining noise after both fixing rounds: one test file with a deliberately
fake key, and one commented-out example line in a doc — both dismissible by
a human in seconds, documented below rather than chased further.

### Third round: dogfooding on its own repo

Running the real CI workflow against agentfirewall's own history (the
exact command `.github/workflows/agentfirewall.yml` runs) caught a
provenance bug: a commit I wrote by hand, describing a fix for how the
scanner flags `secret: "OPENAI_API_KEY"`, got tagged `agent-likely` —
because the *commit message itself* mentioned "OpenAI" in prose, and the
old check scanned the whole free-form commit body for any tool-name
substring. Completely ordinary commits that merely discuss an AI tool by
name would trip this forever. Fixed by only treating structured fields as
a real signal: the author name/email, and explicit `Co-authored-by:`
trailer lines — not prose anywhere in the body.

### Fourth round: specificity check on two large, heavily-reviewed projects

The first three rounds were about *recall* (finding real bugs). This round
checked the opposite failure mode — does it stay quiet on mature code it
has no business flagging? [Playwright](https://github.com/microsoft/playwright)
(Microsoft, hundreds of workflows and Dockerfiles) came back with exactly
**7 findings total**: 5 test-fixture TLS private keys under `tests/`
(expected — client-certificate test assets) and 2 Dockerfiles with
genuinely no `USER` directive, confirmed by reading one end-to-end.
[ComfyUI](https://github.com/comfyanonymous/ComfyUI) came back with **3
findings**, all the same real issue: `github.head_ref` (an attacker-
controllable PR branch name) interpolated directly into a `git
checkout`/`push` step in `.github/workflows/update-version.yml`, partially
but not fully mitigated by a same-repo guard the workflow also has.

This run did surface one more false positive: `secret_path =
"/private/assets/secret.safetensors"` in ComfyUI's own test suite — a
variable about a *file path* that happens to contain the word "secret" in
both the name and the string, not a credential. Fixed by treating a
quoted value that looks like an absolute, multi-segment filesystem path as
a placeholder — a real secret is essentially never shaped like a POSIX
path.

Four independent codebases in, the pattern holds: real, well-maintained
projects produce a small handful of findings, almost all genuine; the
false-positive classes keep getting narrower and more specific with each
round instead of multiplying.

## Use it as a GitHub Action

The whole point is that nobody has to clone or build this to use it. Add a
workflow like this to any repo:

```yaml
name: agentfirewall
on:
  pull_request:
permissions:
  contents: read
  security-events: write   # only needed if upload-sarif stays true
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0      # needed so --diff has the base branch to compare against
      - uses: bharathwebdev/agentfirewall@v1
        with:
          diff: origin/${{ github.base_ref }}   # only scan what the PR actually changed
          fail-on: high                          # critical|high|medium|low
```

That's it — no Go toolchain to install yourself, the action builds and runs
the scanner, uploads results as inline SARIF annotations on the PR, and
fails the check if anything at or above `fail-on` is found. Every input has
a sane default; see `action.yml` for the full list (`path`, `format`,
`sarif-file`, `upload-sarif`).

`.github/workflows/agentfirewall.yml` in this repo is the real, dogfooded
example: it references the action via `uses: ./` so every PR to this repo
exercises the exact same `action.yml` anyone else installs.

## Project layout

```
action.yml              GitHub Action wrapper (builds + runs the CLI below)
cmd/agentfirewall/     CLI entrypoint (flag parsing, exit codes)
internal/scan/         rule engine — one file per language/config family
internal/report/       text / json / sarif output formatters
internal/provenance/   git-history heuristic for "did an agent write this"
internal/scan/testdata/  fixture repos (vulnerable + clean) used by tests
```

## Testing

```sh
go test ./...
```

Every rule has a unit test asserting it fires on a vulnerable fixture and
stays silent on the equivalent clean code (a noisy scanner that cries wolf
is worse than no scanner). `scan_integration_test.go` runs the whole
pipeline — walk, dispatch, every rule family, provenance, sort — over two
small fixture repos and asserts the vulnerable one trips every rule while
the clean one stays silent.

## Known limitations (it's an MVP)

- Detection is regex/heuristic-based, not a real HCL/YAML AST parser — it
  will have blind spots a determined adversary could route around. Good
  enough to catch what AI agents actually tend to produce; not a substitute
  for a full SAST tool on code you don't trust at all.
- Provenance tagging is a best-effort guess from git history, not a
  cryptographic attestation.
- Terraform block-type detection (`ingress` vs `egress`) uses proximity in
  the source text, not real HCL parsing — unusual formatting can confuse it.
- The generic secret rule still has residual false positives on `_test.go`
  files with deliberately fake credentials, and on constants that merely
  *name* a secret (`registryAuthSecretName = "catalog-registry-pull"`).
  Both are easy for a human to dismiss in seconds; neither is worth chasing
  with more regex versus a real AST.

## Roadmap — Phase 2

The bigger, slower-to-build half of the thesis: a runtime gateway that
enforces per-agent token budgets, tool-permission scopes, and inter-agent
handoff contracts live, plus a reversible audit log of what an agent
actually did. This CLI is the beachhead that earns the distribution and
trust that layer needs before anyone would pay for it.

# test-action-e2e: validating the packaged action end-to-end on real GitHub Actions infra
