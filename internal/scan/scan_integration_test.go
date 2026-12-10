package scan

import "testing"

// TestRun_VulnerableRepo exercises the full pipeline — walk, dispatch,
// every rule family, provenance tagging, sort — the way `agentfirewall scan .`
// actually runs in CI, over a small fixture repo with one known issue per rule.
func TestRun_VulnerableRepo(t *testing.T) {
	files, err := CollectFiles([]string{"testdata/vulnerable"}, "")
	if err != nil {
		t.Fatal(err)
	}
	findings, err := Run(files)
	if err != nil {
		t.Fatal(err)
	}

	want := []string{
		"D001", "D002", "D003", "D004", // Dockerfile
		"T001", "T002", "T003", "T004", "T005", // Terraform
		"A001", "A002", "A003", "A004", // GitHub Actions
		"K001", "K002", "K003", "K004", // Kubernetes
		"S001", "S002", // generic secrets
	}
	for _, rule := range want {
		if !hasRule(findings, rule) {
			t.Errorf("expected rule %s to fire somewhere in the vulnerable fixture tree, it did not (got %d findings)", rule, len(findings))
		}
	}

	hasCritical := false
	for _, f := range findings {
		if f.Severity == SeverityCritical {
			hasCritical = true
		}
		if f.SeverityStr == "" {
			t.Errorf("finding %s has empty SeverityStr", f.RuleID)
		}
	}
	if !hasCritical {
		t.Error("expected at least one CRITICAL finding in the vulnerable fixture tree")
	}
}

// TestRun_CleanRepo is the control: equivalent, properly-written infra that
// should not trip any high-signal rule. A noisy scanner that cries wolf on
// clean code is worse than no scanner.
func TestRun_CleanRepo(t *testing.T) {
	files, err := CollectFiles([]string{"testdata/clean"}, "")
	if err != nil {
		t.Fatal(err)
	}
	findings, err := Run(files)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Errorf("expected zero findings in the clean fixture tree, got %+v", findings)
	}
}

func TestCollectFiles_SkipsGitAndVendorDirs(t *testing.T) {
	files, err := CollectFiles([]string{"testdata/vulnerable"}, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if containsSegment(f, ".git") || containsSegment(f, "node_modules") || containsSegment(f, "vendor") {
			t.Errorf("walk should have skipped %s", f)
		}
	}
}

func containsSegment(path, seg string) bool {
	for _, part := range splitPath(path) {
		if part == seg {
			return true
		}
	}
	return false
}

func splitPath(path string) []string {
	var parts []string
	cur := ""
	for _, c := range path {
		if c == '/' || c == '\\' {
			if cur != "" {
				parts = append(parts, cur)
				cur = ""
			}
			continue
		}
		cur += string(c)
	}
	if cur != "" {
		parts = append(parts, cur)
	}
	return parts
}
