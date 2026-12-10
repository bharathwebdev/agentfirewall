package report

import (
	"bytes"
	"encoding/json"
	"testing"

	"agentfirewall/internal/scan"
)

// TestSARIF_EmptyFindingsProducesValidArrays reproduces a real failure
// found running the packaged GitHub Action for real: on a clean scan (the
// overwhelmingly common case — most PRs touch no infra files at all),
// `rules` and `results` were nil slices, which encoding/json marshals as
// `null`. GitHub's SARIF upload rejects that outright: "is not of a
// type(s) array". Every rule-specific test fixture has at least one
// finding, so nothing local ever exercised this path before a real CI run did.
func TestSARIF_EmptyFindingsProducesValidArrays(t *testing.T) {
	var buf bytes.Buffer
	if err := SARIF(nil, &buf); err != nil {
		t.Fatal(err)
	}

	var doc struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Rules json.RawMessage `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results json.RawMessage `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("output wasn't even valid JSON: %v\n%s", err, buf.String())
	}
	if len(doc.Runs) != 1 {
		t.Fatalf("expected exactly one run, got %d", len(doc.Runs))
	}
	if string(doc.Runs[0].Tool.Driver.Rules) != "[]" {
		t.Errorf("rules = %s, want [] (not null — GitHub's SARIF upload rejects null here)", doc.Runs[0].Tool.Driver.Rules)
	}
	if string(doc.Runs[0].Results) != "[]" {
		t.Errorf("results = %s, want [] (not null — GitHub's SARIF upload rejects null here)", doc.Runs[0].Results)
	}
}

func TestSARIF_WithFindingsStillValid(t *testing.T) {
	findings := []scan.Finding{
		{RuleID: "D001", Severity: scan.SeverityHigh, SeverityStr: "HIGH", File: "Dockerfile", Line: 1, Message: "runs as root", Remediation: "add USER"},
	}
	var buf bytes.Buffer
	if err := SARIF(findings, &buf); err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("output wasn't valid JSON: %v", err)
	}
}

func TestText_EmptyFindings(t *testing.T) {
	var buf bytes.Buffer
	Text(nil, &buf)
	if buf.Len() == 0 {
		t.Error("expected some output even for a clean scan")
	}
}

func TestJSON_EmptyFindingsIsArray(t *testing.T) {
	var buf bytes.Buffer
	if err := JSON(nil, &buf); err != nil {
		t.Fatal(err)
	}
	got := string(bytes.TrimSpace(buf.Bytes()))
	if got != "[]" {
		t.Errorf("JSON(nil) = %q, want %q — a CI script doing `jq length` on a clean scan shouldn't get null", got, "[]")
	}
}
