package scan

import (
	"os"
	"regexp"
	"strings"
)

var (
	actPullRequestTarget = regexp.MustCompile(`(?m)^\s*pull_request_target\s*:?`)
	actWorkflowRun       = regexp.MustCompile(`(?m)^\s*workflow_run\s*:?`)
	actPermissionsKey    = regexp.MustCompile(`(?m)^\s*permissions\s*:`)
	actWriteAll          = regexp.MustCompile(`permissions\s*:\s*write-all`)
	actCheckoutUses      = regexp.MustCompile(`uses:\s*actions/checkout@`)
	actUntrustedRef      = regexp.MustCompile(`ref:\s*\$\{\{\s*github\.event\.pull_request\.head\.(sha|ref)\s*\}\}`)
	actCurlPipe          = regexp.MustCompile(`(?i)(curl|wget)[^|\n]*\|\s*(sudo\s+)?(bash|sh)\b`)
	actUntrustedExpr     = regexp.MustCompile(`\$\{\{\s*github\.event\.(pull_request\.(title|body|head\.ref|head\.label)|issue\.(title|body)|comment\.body|pull_request\.head\.repo\.full_name)\s*\}\}|\$\{\{\s*github\.head_ref\s*\}\}`)
)

// ScanWorkflow applies CI-pipeline rules to a single GitHub Actions workflow file.
func ScanWorkflow(path string) ([]Finding, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	content := string(raw)
	lines := strings.Split(content, "\n")

	var findings []Finding

	hasPullRequestTarget := actPullRequestTarget.MatchString(content)
	hasWorkflowRun := actWorkflowRun.MatchString(content)

	if hasPullRequestTarget {
		for i, line := range lines {
			if actCheckoutUses.MatchString(line) {
				if withinWindow(lines, i, 4, actUntrustedRef) {
					findings = append(findings, Finding{
						RuleID:      "A001",
						Severity:    SeverityCritical,
						File:        path,
						Line:        i + 1,
						Message:     "pull_request_target workflow checks out the PR's own head ref — a classic 'pwn request': forked-repo code runs with base-repo secrets",
						Remediation: "either use pull_request (not _target) for untrusted code, or never check out head.sha/head.ref inside a pull_request_target job",
					})
				}
			}
		}
	}

	if actWriteAll.MatchString(content) {
		line := lineOf(lines, actWriteAll)
		findings = append(findings, Finding{
			RuleID:      "A002",
			Severity:    SeverityHigh,
			File:        path,
			Line:        line,
			Message:     "workflow grants permissions: write-all to the GITHUB_TOKEN",
			Remediation: "grant only the specific scopes the job needs, e.g. `contents: read`, `pull-requests: write`",
		})
	}

	for i, line := range lines {
		if actCurlPipe.MatchString(line) {
			findings = append(findings, Finding{
				RuleID:      "A003",
				Severity:    SeverityHigh,
				File:        path,
				Line:        i + 1,
				Message:     "CI step pipes a remote download straight into a shell",
				Remediation: "download, verify the checksum/signature, then execute — never pipe straight into bash/sh in CI",
			})
		}
		if actUntrustedExpr.MatchString(line) && inRunBlock(lines, i) {
			findings = append(findings, Finding{
				RuleID:      "A004",
				Severity:    SeverityHigh,
				File:        path,
				Line:        i + 1,
				Message:     "attacker-controlled value (PR title/body/branch name, issue/comment text) interpolated directly inside a run: shell step — classic GitHub Actions script-injection vector",
				Remediation: "pass the value through an `env:` variable first and reference it as $VAR in the shell step, never inline the ${{ }} expression into a run: command",
			})
		}
	}

	if (hasPullRequestTarget || hasWorkflowRun) && !actPermissionsKey.MatchString(content) {
		findings = append(findings, Finding{
			RuleID:      "A005",
			Severity:    SeverityMedium,
			File:        path,
			Line:        1,
			Message:     "pull_request_target/workflow_run trigger with no explicit permissions: block — relies on the default (often broad) token scope",
			Remediation: "add a top-level `permissions:` block that grants only what the job needs",
		})
	}

	return findings, nil
}

func lineOf(lines []string, re *regexp.Regexp) int {
	for i, l := range lines {
		if re.MatchString(l) {
			return i + 1
		}
	}
	return 1
}

// inRunBlock reports whether line i sits inside a `run:` step's shell
// content — either an inline `run: cmd` line, or a content line nested
// under a `run: |` block scalar. Siblings like `env:` or `with:` at the
// same indentation are not run content, even though they commonly carry
// the exact same ${{ }} expression text in the "safe" pattern.
func inRunBlock(lines []string, i int) bool {
	if strings.HasPrefix(stripListDash(strings.TrimSpace(lines[i])), "run:") {
		rest := strings.TrimSpace(strings.TrimPrefix(stripListDash(strings.TrimSpace(lines[i])), "run:"))
		return rest != "" && rest != "|" && rest != ">" && rest != "|-" && rest != ">-"
	}

	indentL := indentOf(lines[i])
	for j := i - 1; j >= 0; j-- {
		if strings.TrimSpace(lines[j]) == "" {
			continue
		}
		indentJ := indentOf(lines[j])
		if indentJ < indentL {
			return strings.HasPrefix(stripListDash(strings.TrimSpace(lines[j])), "run:")
		}
		// indentJ >= indentL: a sibling content line or deeper nesting,
		// keep walking back to find the actual parent key.
	}
	return false
}

// stripListDash removes a leading YAML sequence marker ("- ") so
// `- run: cmd` is recognized the same way as a bare `run: cmd` key.
func stripListDash(s string) string {
	for strings.HasPrefix(s, "- ") {
		s = s[2:]
	}
	return s
}

func indentOf(s string) int {
	return len(s) - len(strings.TrimLeft(s, " "))
}
