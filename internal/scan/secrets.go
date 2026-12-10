package scan

import (
	"os"
	"regexp"
	"strings"
)

var (
	secretPrivateKeyHeader = regexp.MustCompile(`-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----`)
	secretAWSKey           = regexp.MustCompile(`AKIA[0-9A-Z]{16}`)
	secretAssignment       = regexp.MustCompile(`(?i)(password|secret|api[_-]?key|access[_-]?token|private[_-]?token)[A-Za-z0-9_-]*\s*[:=]\s*['"]?([A-Za-z0-9/+_.\-]{10,})['"]?`)
)

var secretPlaceholders = []string{
	"changeme", "example", "xxxxxxxxxx", "your_api_key_here", "redacted",
	"placeholder", "insert_key_here", "todo", "fixme", "dummy", "fake",
}

// ScanForSecrets applies file-type-agnostic secret-detection rules. It is run
// against every text file the walker visits, in addition to the language-
// specific rules for that file type.
func ScanForSecrets(path string) ([]Finding, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	content := string(raw)
	lines := strings.Split(content, "\n")

	var findings []Finding

	for i, line := range lines {
		if secretPrivateKeyHeader.MatchString(line) {
			findings = append(findings, Finding{
				RuleID:      "S001",
				Severity:    SeverityCritical,
				File:        path,
				Line:        i + 1,
				Message:     "private key material committed to the repository",
				Remediation: "revoke and rotate this key immediately, then remove it from the full git history (not just HEAD)",
			})
			continue
		}
		if secretAWSKey.MatchString(line) {
			findings = append(findings, Finding{
				RuleID:      "S001",
				Severity:    SeverityCritical,
				File:        path,
				Line:        i + 1,
				Message:     "AWS access key literal committed to the repository",
				Remediation: "revoke the key in IAM immediately and move credentials to a secrets manager",
			})
			continue
		}
		if m := secretAssignment.FindStringSubmatch(line); m != nil && !isPlaceholder(m[2]) {
			findings = append(findings, Finding{
				RuleID:      "S002",
				Severity:    SeverityHigh,
				File:        path,
				Line:        i + 1,
				Message:     "credential-looking literal assigned directly in source/config",
				Remediation: "load this value from an environment variable or secrets manager instead of hardcoding it",
			})
		}
	}

	return findings, nil
}

// referencePrefixes are value prefixes that mean "this is a pointer to a
// secret, not the secret itself" — Terraform/code variable references
// rather than literals.
var referencePrefixes = []string{
	"var.", "data.", "local.", "module.", "env.",
	"process.env", "os.environ", "os.getenv",
}

func isPlaceholder(v string) bool {
	low := strings.ToLower(v)
	for _, p := range secretPlaceholders {
		if strings.Contains(low, p) {
			return true
		}
	}
	// Terraform/shell variable references like ${var.x} or $VAR aren't literals.
	if strings.HasPrefix(v, "$") || strings.Contains(v, "{{") {
		return true
	}
	for _, p := range referencePrefixes {
		if strings.HasPrefix(low, p) {
			return true
		}
	}
	return false
}
