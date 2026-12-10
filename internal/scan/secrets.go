package scan

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	secretPrivateKeyHeader = regexp.MustCompile(`-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----`)
	secretAWSKey           = regexp.MustCompile(`AKIA[0-9A-Z]{16}`)

	// secretAssignmentQuoted requires the match to span to the end of the
	// line (only a trailing comma/comment allowed) AND requires the value
	// itself to be quoted, with the same quote character closing it.
	//
	// Used for actual source code (.go, .js, .py, ...). In code, a real
	// hardcoded secret is always a string literal — it has to be quoted to
	// compile. An *unquoted* token next to "secret"/"token"/etc. is always
	// an identifier or field access (`secret: tr.AccessToken`), never a
	// leaked value, so requiring quotes here is a correctness condition,
	// not just a noise filter.
	secretAssignmentQuoted = regexp.MustCompile(`(?i)(password|secret|api[_-]?key|access[_-]?token|private[_-]?token)[A-Za-z0-9_-]{0,8}["']?\s*[:=]+\s*['"]([A-Za-z0-9/+_.\-]{10,})['"]\s*,?\s*(#.*|//.*)?\r?$`)

	// secretAssignmentBare is the same shape without the quote requirement,
	// for plain config files (.env, .yaml, .tf, ...) where a standalone
	// `KEY=value` line is the normal, unquoted way to write a real secret.
	secretAssignmentBare = regexp.MustCompile(`(?i)(password|secret|api[_-]?key|access[_-]?token|private[_-]?token)[A-Za-z0-9_-]{0,8}\s*[:=]+\s*([A-Za-z0-9/+_.\-]{10,})\s*(#.*)?\r?$`)
)

// codeExtensions are real programming-language source files, where
// secretAssignmentBare must not run — see its doc comment above.
var codeExtensions = map[string]bool{
	".go": true, ".js": true, ".jsx": true, ".ts": true, ".tsx": true,
	".py": true, ".rb": true, ".java": true, ".kt": true, ".swift": true,
	".c": true, ".cpp": true, ".h": true, ".hpp": true, ".cs": true,
	".php": true, ".rs": true, ".scala": true, ".m": true, ".mm": true,
	".ex": true, ".exs": true,
}

// awsExampleMarker is AWS's own documented placeholder suffix: every
// official AWS SDK/doc example access key (canonically
// AKIAIOSFODNN7EXAMPLE) ends in this word. Real access keys are random and
// astronomically unlikely to end this way, so this one check removes an
// entire well-known class of false positive for free.
const awsExampleMarker = "EXAMPLE"

var secretPlaceholders = []string{
	"changeme", "example", "xxxxxxxxxx", "redacted",
	"placeholder", "insert_key_here", "todo", "fixme", "dummy", "fake",
	// "your" catches every real-world flavor of this doc/.env convention —
	// your_api_key_here, your_google_api_key_here, fc-your-api-key,
	// YOUR-TOKEN — found scanning firecrawl's own README/.env.example
	// files, where "your_api_key_here" alone missed anything with a
	// service name spliced into the middle.
	"your",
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
	isCode := codeExtensions[strings.ToLower(filepath.Ext(path))]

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
		if m := secretAWSKey.FindString(line); m != "" && !strings.Contains(m, awsExampleMarker) {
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
		if m := secretAssignmentQuoted.FindStringSubmatch(line); m != nil && !isPlaceholder(m[2]) {
			findings = append(findings, Finding{
				RuleID:      "S002",
				Severity:    SeverityHigh,
				File:        path,
				Line:        i + 1,
				Message:     "credential-looking literal assigned directly in source/config",
				Remediation: "load this value from an environment variable or secrets manager instead of hardcoding it",
			})
			continue
		}
		if !isCode {
			if m := secretAssignmentBare.FindStringSubmatch(line); m != nil && !isPlaceholder(m[2]) {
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

// looksLikeFilesystemPath matches an absolute, multi-segment path
// (/private/assets/secret.safetensors). Found scanning ComfyUI's own test
// suite: `secret_path = "/private/assets/secret.safetensors"` is a test
// fixture naming a *file path* that happens to contain the word "secret" —
// the variable is about where a file lives, not a credential. A real
// secret value is essentially never a POSIX path with multiple segments.
var looksLikeFilesystemPath = regexp.MustCompile(`^/[^/]+/[^/]+`)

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
	if looksLikeFilesystemPath.MatchString(v) {
		return true
	}
	for _, p := range referencePrefixes {
		if strings.HasPrefix(low, p) {
			return true
		}
	}
	return false
}
