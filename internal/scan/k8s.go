package scan

import (
	"os"
	"regexp"
	"strings"
)

var (
	k8sPrivileged    = regexp.MustCompile(`privileged:\s*true`)
	k8sHostNetwork   = regexp.MustCompile(`hostNetwork:\s*true`)
	k8sHostPID       = regexp.MustCompile(`hostPID:\s*true`)
	k8sRunAsRoot     = regexp.MustCompile(`runAsUser:\s*0\b`)
	k8sContainersKey = regexp.MustCompile(`(?m)^\s*containers:\s*$`)
	k8sLimitsKey     = regexp.MustCompile(`(?m)^\s*limits:\s*$`)
)

// ScanKubernetes applies pod-security rules to a single Kubernetes manifest.
func ScanKubernetes(path string) ([]Finding, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	content := string(raw)
	lines := strings.Split(content, "\n")

	var findings []Finding

	for i, line := range lines {
		switch {
		case k8sPrivileged.MatchString(line):
			findings = append(findings, Finding{
				RuleID:      "K001",
				Severity:    SeverityCritical,
				File:        path,
				Line:        i + 1,
				Message:     "container runs in privileged mode (full host device/kernel access)",
				Remediation: "remove privileged: true; grant only the specific Linux capabilities the container needs via `capabilities.add`",
			})
		case k8sHostNetwork.MatchString(line) || k8sHostPID.MatchString(line):
			findings = append(findings, Finding{
				RuleID:      "K002",
				Severity:    SeverityHigh,
				File:        path,
				Line:        i + 1,
				Message:     "pod shares the host's network or PID namespace",
				Remediation: "remove hostNetwork/hostPID unless this is a node-level agent that genuinely needs it",
			})
		case k8sRunAsRoot.MatchString(line):
			findings = append(findings, Finding{
				RuleID:      "K004",
				Severity:    SeverityHigh,
				File:        path,
				Line:        i + 1,
				Message:     "container explicitly runs as UID 0 (root)",
				Remediation: "set runAsNonRoot: true and runAsUser to a non-zero UID",
			})
		}
	}

	if k8sContainersKey.MatchString(content) && !k8sLimitsKey.MatchString(content) {
		findings = append(findings, Finding{
			RuleID:      "K003",
			Severity:    SeverityMedium,
			File:        path,
			Line:        1,
			Message:     "no container in this manifest sets resources.limits — a runaway process can starve the whole node",
			Remediation: "set resources.limits.cpu and resources.limits.memory on every container",
		})
	}

	return findings, nil
}
