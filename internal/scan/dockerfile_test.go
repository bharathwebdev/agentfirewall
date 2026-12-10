package scan

import (
	"os"
	"path/filepath"
	"testing"
)

func writeTemp(t *testing.T, name, content string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("writing fixture: %v", err)
	}
	return path
}

func hasRule(findings []Finding, ruleID string) bool {
	for _, f := range findings {
		if f.RuleID == ruleID {
			return true
		}
	}
	return false
}

func TestScanDockerfile_DetectsRootUser(t *testing.T) {
	path := writeTemp(t, "Dockerfile", "FROM golang:1.22\nCOPY . .\nCMD [\"./app\"]\n")
	findings, err := ScanDockerfile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !hasRule(findings, "D001") {
		t.Errorf("expected D001 (root user) in %+v", findings)
	}
}

func TestScanDockerfile_NonRootUserClean(t *testing.T) {
	path := writeTemp(t, "Dockerfile", "FROM golang:1.22.4\nCOPY . .\nUSER 1000\nCMD [\"./app\"]\n")
	findings, err := ScanDockerfile(path)
	if err != nil {
		t.Fatal(err)
	}
	if hasRule(findings, "D001") {
		t.Errorf("did not expect D001, got %+v", findings)
	}
}

func TestScanDockerfile_DetectsLatestTag(t *testing.T) {
	path := writeTemp(t, "Dockerfile", "FROM ubuntu:latest\nUSER 1000\n")
	findings, err := ScanDockerfile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !hasRule(findings, "D002") {
		t.Errorf("expected D002 (unpinned tag) in %+v", findings)
	}
}

func TestScanDockerfile_DetectsCurlPipeBash(t *testing.T) {
	path := writeTemp(t, "Dockerfile", "FROM ubuntu:22.04\nUSER 1000\nRUN curl -sSL https://x.example/i.sh | bash\n")
	findings, err := ScanDockerfile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !hasRule(findings, "D003") {
		t.Errorf("expected D003 (curl|bash) in %+v", findings)
	}
}

func TestScanDockerfile_DetectsBakedSecret(t *testing.T) {
	path := writeTemp(t, "Dockerfile", "FROM ubuntu:22.04\nUSER 1000\nENV API_KEY=sk_live_abcdef1234567890\n")
	findings, err := ScanDockerfile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !hasRule(findings, "D004") {
		t.Errorf("expected D004 (baked secret) in %+v", findings)
	}
}
