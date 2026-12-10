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

## CI integration

`.github/workflows/agentfirewall.yml` runs this tool against every PR in
this repo: builds it, runs the test suite, scans only the files changed
relative to the PR's base branch, uploads SARIF so findings show up as
inline PR annotations, then fails the check on anything high-severity or
worse. Copy that workflow into any repo that has `agentfirewall` vendored
or installed.

## Project layout

```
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

## Roadmap — Phase 2

The bigger, slower-to-build half of the thesis: a runtime gateway that
enforces per-agent token budgets, tool-permission scopes, and inter-agent
handoff contracts live, plus a reversible audit log of what an agent
actually did. This CLI is the beachhead that earns the distribution and
trust that layer needs before anyone would pay for it.
