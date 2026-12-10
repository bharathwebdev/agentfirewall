package scan

import (
	"bufio"
	"os"
	"regexp"
	"strings"
)

var (
	dockerCurlPipe   = regexp.MustCompile(`(?i)(curl|wget)[^|]*\|\s*(sudo\s+)?(bash|sh)\b`)
	dockerSecretEnv  = regexp.MustCompile(`(?i)^(ENV|ARG)\s+\w*(PASSWORD|SECRET|API_KEY|APIKEY|TOKEN|PRIVATE_KEY)\w*\s*=?\s*\S+`)
	dockerFromLatest = regexp.MustCompile(`(?i)^FROM\s+\S+:latest\b`)
	dockerFromBare   = regexp.MustCompile(`(?i)^FROM\s+[^\s:@]+\s*$`) // no tag at all, implies :latest
)

// ScanDockerfile applies agent-authored-container rules to a single Dockerfile.
func ScanDockerfile(path string) ([]Finding, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var findings []Finding
	sawUser := false
	lastUserIsRoot := false

	sc := bufio.NewScanner(f)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		raw := sc.Text()
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		upper := strings.ToUpper(line)

		if strings.HasPrefix(upper, "USER ") {
			sawUser = true
			user := strings.TrimSpace(line[5:])
			lastUserIsRoot = user == "root" || user == "0"
		}

		if dockerCurlPipe.MatchString(line) {
			findings = append(findings, Finding{
				RuleID:      "D003",
				Severity:    SeverityHigh,
				File:        path,
				Line:        lineNo,
				Message:     "pipes a remote download straight into a shell (curl|bash or wget|sh)",
				Remediation: "download to a file, verify its checksum/signature, then execute — never pipe straight to a shell",
			})
		}

		if dockerSecretEnv.MatchString(line) {
			findings = append(findings, Finding{
				RuleID:      "D004",
				Severity:    SeverityCritical,
				File:        path,
				Line:        lineNo,
				Message:     "bakes a credential-looking value into the image via ENV/ARG",
				Remediation: "inject secrets at runtime (orchestrator secret store, mounted file, or --env on `docker run`), never at build time",
			})
		}

		if dockerFromLatest.MatchString(line) || dockerFromBare.MatchString(line) {
			findings = append(findings, Finding{
				RuleID:      "D002",
				Severity:    SeverityMedium,
				File:        path,
				Line:        lineNo,
				Message:     "base image has no pinned tag/digest, build is not reproducible",
				Remediation: "pin to a specific version tag or, better, a content digest (image@sha256:...)",
			})
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}

	if !sawUser || lastUserIsRoot {
		findings = append(findings, Finding{
			RuleID:      "D001",
			Severity:    SeverityHigh,
			File:        path,
			Line:        1,
			Message:     "container runs as root (no non-root USER set)",
			Remediation: "add a dedicated user and `USER <uid>` before the final CMD/ENTRYPOINT",
		})
	}

	return findings, nil
}
