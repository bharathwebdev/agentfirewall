package scan

import (
	"fmt"

	"agentfirewall/internal/provenance"
)

// Severity ranks how urgently a Finding needs human attention before merge.
type Severity int

const (
	SeverityLow Severity = iota
	SeverityMedium
	SeverityHigh
	SeverityCritical
)

func (s Severity) String() string {
	switch s {
	case SeverityCritical:
		return "CRITICAL"
	case SeverityHigh:
		return "HIGH"
	case SeverityMedium:
		return "MEDIUM"
	default:
		return "LOW"
	}
}

// ParseSeverity turns a CLI-facing threshold string into a Severity.
func ParseSeverity(s string) (Severity, error) {
	switch s {
	case "critical":
		return SeverityCritical, nil
	case "high":
		return SeverityHigh, nil
	case "medium":
		return SeverityMedium, nil
	case "low":
		return SeverityLow, nil
	default:
		return 0, fmt.Errorf("unknown severity %q (want critical|high|medium|low)", s)
	}
}

// Finding is a single rule violation detected in a scanned file.
type Finding struct {
	RuleID      string            `json:"rule_id"`
	Severity    Severity          `json:"-"`
	SeverityStr string            `json:"severity"`
	File        string            `json:"file"`
	Line        int               `json:"line"`
	Message     string            `json:"message"`
	Remediation string            `json:"remediation"`
	Provenance  provenance.Status `json:"provenance,omitempty"`
}

// Rank is used for sorting findings worst-first.
func (f Finding) Rank() int { return int(f.Severity) }
