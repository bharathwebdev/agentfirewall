// Package report renders scan.Finding slices in the formats a human (text),
// a CI script (json), or GitHub's own PR annotations (sarif) each want.
package report

import (
	"encoding/json"
	"fmt"
	"io"

	"agentfirewall/internal/scan"
)

// Text writes a human-readable, worst-first findings report plus a summary
// line, in the shape you'd want staring at a failed CI check.
func Text(findings []scan.Finding, w io.Writer) {
	if len(findings) == 0 {
		fmt.Fprintln(w, "agentfirewall: no findings. clean.")
		return
	}

	counts := map[scan.Severity]int{}
	for _, f := range findings {
		counts[f.Severity]++
		prov := ""
		if f.Provenance != "" {
			prov = fmt.Sprintf("  [%s]", f.Provenance)
		}
		fmt.Fprintf(w, "%-8s %-5s %s:%d\n", f.Severity, f.RuleID, f.File, f.Line)
		fmt.Fprintf(w, "         %s%s\n", f.Message, prov)
		fmt.Fprintf(w, "         fix: %s\n\n", f.Remediation)
	}

	fmt.Fprintf(w, "---\n%d finding(s): %d critical, %d high, %d medium, %d low\n",
		len(findings),
		counts[scan.SeverityCritical], counts[scan.SeverityHigh],
		counts[scan.SeverityMedium], counts[scan.SeverityLow])
}

// JSON writes the findings as a machine-readable array for scripts/CI glue.
func JSON(findings []scan.Finding, w io.Writer) error {
	// Same shape issue as SARIF below: a nil slice marshals as `null`,
	// which breaks any consumer that always treats this output as a JSON
	// array (`jq length`, `jq '.[]'`). A clean scan is the common case, so
	// guarantee `[]` instead.
	if findings == nil {
		findings = []scan.Finding{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(findings)
}

// --- SARIF -------------------------------------------------------------
//
// A minimal SARIF 2.1.0 document — just enough for
// `github/codeql-action/upload-sarif` to turn findings into inline PR
// annotations. https://docs.github.com/en/code-security/code-scanning

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name  string      `json:"name"`
	Rules []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string    `json:"id"`
	ShortDescription sarifText `json:"shortDescription"`
	FullDescription  sarifText `json:"fullDescription"`
	Help             sarifText `json:"help"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	Level     string          `json:"level"`
	Message   sarifText       `json:"message"`
	Locations []sarifLocation `json:"locations"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           sarifRegion           `json:"region"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

func sarifLevel(s scan.Severity) string {
	switch s {
	case scan.SeverityCritical, scan.SeverityHigh:
		return "error"
	case scan.SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}

// SARIF writes the findings as a SARIF 2.1.0 log for GitHub code scanning.
func SARIF(findings []scan.Finding, w io.Writer) error {
	seenRules := map[string]bool{}
	// Must be non-nil: encoding/json marshals a nil slice as `null`, and
	// GitHub's SARIF upload rejects that outright ("instance.runs[0].results
	// is not of a type(s) array") on the very common clean-scan case where
	// there's nothing to append to either slice. Found by a real CI run,
	// not by inspection -- every local hand-check used a fixture with at
	// least one finding, which never exercised the zero-findings path.
	rules := []sarifRule{}
	results := []sarifResult{}

	for _, f := range findings {
		if !seenRules[f.RuleID] {
			seenRules[f.RuleID] = true
			rules = append(rules, sarifRule{
				ID:               f.RuleID,
				ShortDescription: sarifText{Text: f.Message},
				FullDescription:  sarifText{Text: f.Message},
				Help:             sarifText{Text: f.Remediation},
			})
		}
		results = append(results, sarifResult{
			RuleID:  f.RuleID,
			Level:   sarifLevel(f.Severity),
			Message: sarifText{Text: f.Message + " — " + f.Remediation},
			Locations: []sarifLocation{{
				PhysicalLocation: sarifPhysicalLocation{
					ArtifactLocation: sarifArtifactLocation{URI: f.File},
					Region:           sarifRegion{StartLine: maxInt(f.Line, 1)},
				},
			}},
		})
	}

	doc := sarifLog{
		Schema:  "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool:    sarifTool{Driver: sarifDriver{Name: "agentfirewall", Rules: rules}},
			Results: results,
		}},
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
