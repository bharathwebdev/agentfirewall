package scan

import "testing"

func TestScanForSecrets_DetectsAWSKey(t *testing.T) {
	path := writeTemp(t, "config.txt", "aws_key = AKIAABCDEFGHIJKLMNOP\n")
	findings, err := ScanForSecrets(path)
	if err != nil {
		t.Fatal(err)
	}
	if !hasRule(findings, "S001") {
		t.Errorf("expected S001 (AWS key) in %+v", findings)
	}
}

func TestScanForSecrets_DetectsPrivateKeyBlock(t *testing.T) {
	path := writeTemp(t, "id_rsa", "-----BEGIN RSA PRIVATE KEY-----\nMIIBogIBAAJBAK...\n-----END RSA PRIVATE KEY-----\n")
	findings, err := ScanForSecrets(path)
	if err != nil {
		t.Fatal(err)
	}
	if !hasRule(findings, "S001") {
		t.Errorf("expected S001 (private key) in %+v", findings)
	}
}

func TestScanForSecrets_DetectsGenericAssignment(t *testing.T) {
	path := writeTemp(t, "config.env", "BILLING_SECRET_KEY=notarealkeyABC123456789\n")
	findings, err := ScanForSecrets(path)
	if err != nil {
		t.Fatal(err)
	}
	if !hasRule(findings, "S002") {
		t.Errorf("expected S002 (generic secret assignment) in %+v", findings)
	}
}

func TestScanForSecrets_PlaceholderIsClean(t *testing.T) {
	path := writeTemp(t, "config.env.example", "STRIPE_SECRET_KEY=changeme\nPRIVATE_TOKEN=your_api_key_here\n")
	findings, err := ScanForSecrets(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Errorf("expected no findings for placeholder values, got %+v", findings)
	}
}

// TestScanForSecrets_StructFieldReferenceIsClean reproduces a real false
// positive found by scanning goAgents' own source: a struct literal like
// {secret: "OPENAI_API_KEY", purpose: "..."} names *which* secret to read
// from elsewhere, it doesn't contain one. The old regex only looked for a
// quoted 10+ char string near the word "secret" anywhere on the line, so it
// matched. Real leaks are a standalone `key = value` line; this one has a
// comma and more fields after the value, so it shouldn't match.
func TestScanForSecrets_StructFieldReferenceIsClean(t *testing.T) {
	path := writeTemp(t, "creds.go", `	"openAiApi": {secret: "OPENAI_API_KEY", purpose: "OpenAI API key"},
`)
	findings, err := ScanForSecrets(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Errorf("expected no findings for a mid-expression field reference, got %+v", findings)
	}
}

// TestScanForSecrets_AWSDocExampleKeyIsClean reproduces a real false
// positive found scanning vendored docs: AKIAIOSFODNN7EXAMPLE is AWS's own
// official placeholder access key, used throughout their SDK docs. Every
// real secret scanner special-cases it.
func TestScanForSecrets_AWSDocExampleKeyIsClean(t *testing.T) {
	path := writeTemp(t, "aws.mdx", "the Access Key ID from Step 2 (e.g. `AKIAIOSFODNN7EXAMPLE`).\n")
	findings, err := ScanForSecrets(path)
	if err != nil {
		t.Fatal(err)
	}
	if hasRule(findings, "S001") {
		t.Errorf("did not expect S001 for AWS's documented example key, got %+v", findings)
	}
}

// TestScanForSecrets_UnquotedFieldReferenceInCodeIsClean reproduces a second
// real false positive from scanning goAgents' oauth.go: `AccessToken:
// tr.AccessToken,` — the field NAME "AccessToken" itself satisfies the
// access_token keyword pattern, and the value is an unquoted field access
// ending the line, which the old single bare-or-quoted regex accepted. In
// real source code a literal secret must be a quoted string to compile; an
// unquoted token is always an identifier, never a leaked value.
func TestScanForSecrets_UnquotedFieldReferenceInCodeIsClean(t *testing.T) {
	path := writeTemp(t, "oauth.go", `	conn := Connection{
		AccessToken:  tr.AccessToken,
		RefreshToken: tr.RefreshToken,
	}
`)
	findings, err := ScanForSecrets(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Errorf("expected no findings for unquoted Go field references, got %+v", findings)
	}
}

// TestScanForSecrets_QuotedLiteralInCodeIsStillCaught makes sure the fix
// above didn't overcorrect: an actual hardcoded quoted secret in source code
// must still be flagged.
func TestScanForSecrets_QuotedLiteralInCodeIsStillCaught(t *testing.T) {
	path := writeTemp(t, "config.go", `	apiKey := "notarealkeyABC123456789"
`)
	findings, err := ScanForSecrets(path)
	if err != nil {
		t.Fatal(err)
	}
	if !hasRule(findings, "S002") {
		t.Errorf("expected S002 for a quoted literal secret in source code, got %+v", findings)
	}
}

// TestScanForSecrets_LongIdentifierContainingKeywordIsClean reproduces a
// third real false positive, from a Keycloak theme.properties file:
// `kcFormPasswordVisibilityIconShow=of-icon-eye` names a CSS icon class for
// a password-visibility toggle button — "password" is a true substring of
// the key, but everything after it ("VisibilityIconShow") makes clear this
// isn't a credential at all. Capping how much extra identifier text can
// follow the keyword before hitting `=` lets genuine short suffixes like
// `_KEY` or `SecretKey` through while rejecting long unrelated identifiers.
func TestScanForSecrets_LongIdentifierContainingKeywordIsClean(t *testing.T) {
	path := writeTemp(t, "theme.properties", "kcFormPasswordVisibilityIconShow=of-icon-eye\n")
	findings, err := ScanForSecrets(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Errorf("expected no findings for a long non-secret identifier, got %+v", findings)
	}
}

// TestScanForSecrets_ShortSuffixStillCaught makes sure the cap above didn't
// overcorrect: a real-shaped hardcoded secret with a short, normal suffix
// like _KEY must still be flagged, the same shape found for real in
// goAgents' own docker-compose.yml (SEARXNG_SECRET=..., MINIO_ROOT_PASSWORD=...).
func TestScanForSecrets_ShortSuffixStillCaught(t *testing.T) {
	path := writeTemp(t, "docker-compose.yml", "SEARXNG_SECRET=goagents-searxng-secret\n")
	findings, err := ScanForSecrets(path)
	if err != nil {
		t.Fatal(err)
	}
	if !hasRule(findings, "S002") {
		t.Errorf("expected S002 for a short-suffix hardcoded secret, got %+v", findings)
	}
}

// TestScanForSecrets_ServiceNamedPlaceholderIsClean reproduces a real false
// positive found scanning firecrawl's own .env.example files: the exact
// phrase "your_api_key_here" was in the placeholder list, but real-world
// templates splice a service name into the middle — GOOGLE_API_KEY=
// your_google_api_key_here — which never contains that exact substring.
func TestScanForSecrets_ServiceNamedPlaceholderIsClean(t *testing.T) {
	path := writeTemp(t, ".env.example", "GOOGLE_API_KEY=your_google_api_key_here\n")
	findings, err := ScanForSecrets(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Errorf("expected no findings for a service-named placeholder, got %+v", findings)
	}
}

// TestScanForSecrets_DocPlaceholderWithPrefixIsClean reproduces the same
// convention found in firecrawl's README/SDK docs: "fc-your-api-key" (a
// vendor prefix spliced onto "your-api-key"), which also missed the old
// exact-phrase check.
func TestScanForSecrets_DocPlaceholderWithPrefixIsClean(t *testing.T) {
	path := writeTemp(t, "config.ex", `	config :firecrawl, api_key: "fc-your-api-key"
`)
	findings, err := ScanForSecrets(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Errorf("expected no findings for a prefixed doc placeholder, got %+v", findings)
	}
}

// TestScanForSecrets_FilePathNamedSecretIsClean reproduces a real false
// positive found scanning ComfyUI's own test suite: `secret_path =
// "/private/assets/secret.safetensors"` is a test fixture about a *file
// path* (the test is literally checking that this path never leaks into
// logs) that happens to contain the word "secret" in both the variable
// name and the path string — not a credential at all.
func TestScanForSecrets_FilePathNamedSecretIsClean(t *testing.T) {
	path := writeTemp(t, "test_scanner.py", `    secret_path = "/private/assets/secret.safetensors"
`)
	findings, err := ScanForSecrets(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Errorf("expected no findings for a file-path value, got %+v", findings)
	}
}

func TestScanForSecrets_VariableReferenceIsClean(t *testing.T) {
	path := writeTemp(t, "main.tf", "password = var.db_password_from_secrets_manager\n")
	findings, err := ScanForSecrets(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Errorf("expected no findings for a variable reference, got %+v", findings)
	}
}
