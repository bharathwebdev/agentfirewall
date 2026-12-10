package scan

import (
	"os"
	"regexp"
	"strings"
)

var (
	tfCIDROpen         = regexp.MustCompile(`cidr_blocks\s*=\s*\[[^\]]*"0\.0\.0\.0/0"`)
	tfBlockTypeIngress = regexp.MustCompile(`(?i)\bingress\b`)
	tfBlockTypeEgress  = regexp.MustCompile(`(?i)\begress\b`)
	tfActionWildcard   = regexp.MustCompile(`"?Action"?\s*[:=]\s*"\*"`)
	tfResourceWildcard = regexp.MustCompile(`"?Resource"?\s*[:=]\s*"\*"`)
	tfPublicAccess     = regexp.MustCompile(`publicly_accessible\s*=\s*true`)
	tfS3PublicACL      = regexp.MustCompile(`acl\s*=\s*"public-read(-write)?"`)
	tfAWSKey           = regexp.MustCompile(`AKIA[0-9A-Z]{16}`)
	tfHardcodedSecret  = regexp.MustCompile(`(?i)^\s*(password|secret|api_key|token)\s*=\s*"([^"$][^"]*)"`)
)

// ScanTerraform applies infra-as-code rules to a single .tf file.
func ScanTerraform(path string) ([]Finding, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	lines := strings.Split(string(raw), "\n")

	var findings []Finding

	for i, line := range lines {
		lineNo := i + 1

		if tfCIDROpen.MatchString(line) {
			if nearestBlockType(lines, i) != "egress" {
				findings = append(findings, Finding{
					RuleID:      "T001",
					Severity:    SeverityCritical,
					File:        path,
					Line:        lineNo,
					Message:     "security group rule opens ingress to 0.0.0.0/0 (the entire internet)",
					Remediation: "scope cidr_blocks to known IP ranges, a VPN CIDR, or put the resource behind a load balancer/bastion instead",
				})
			}
		}

		if tfActionWildcard.MatchString(line) {
			if withinWindow(lines, i, 6, tfResourceWildcard) {
				findings = append(findings, Finding{
					RuleID:      "T002",
					Severity:    SeverityCritical,
					File:        path,
					Line:        lineNo,
					Message:     `IAM policy statement grants "Action": "*" over "Resource": "*" (full admin access)`,
					Remediation: "scope the policy to the specific actions and ARNs the role actually needs",
				})
			}
		}

		if tfPublicAccess.MatchString(line) {
			findings = append(findings, Finding{
				RuleID:      "T003",
				Severity:    SeverityHigh,
				File:        path,
				Line:        lineNo,
				Message:     "database/storage resource is marked publicly_accessible = true",
				Remediation: "set publicly_accessible = false and reach it through a VPC, peering connection, or bastion",
			})
		}

		if tfS3PublicACL.MatchString(line) {
			findings = append(findings, Finding{
				RuleID:      "T005",
				Severity:    SeverityHigh,
				File:        path,
				Line:        lineNo,
				Message:     "S3 bucket ACL allows public read/write",
				Remediation: `use acl = "private" and front public content with CloudFront + OAC instead`,
			})
		}

		if m := tfHardcodedSecret.FindStringSubmatch(line); m != nil {
			findings = append(findings, Finding{
				RuleID:      "T004",
				Severity:    SeverityCritical,
				File:        path,
				Line:        lineNo,
				Message:     "literal credential-looking value hardcoded in Terraform source",
				Remediation: "move the value to a secrets manager (AWS Secrets Manager, Vault) and reference it, or at minimum an untracked .tfvars file",
			})
		} else if m := tfAWSKey.FindString(line); m != "" && !strings.Contains(m, awsExampleMarker) {
			findings = append(findings, Finding{
				RuleID:      "T004",
				Severity:    SeverityCritical,
				File:        path,
				Line:        lineNo,
				Message:     "AWS access key literal found in Terraform source",
				Remediation: "revoke this key immediately and move credentials to a secrets manager",
			})
		}
	}

	return findings, nil
}

// nearestBlockType looks backward from line index i for the closest "ingress"
// or "egress" keyword, returning which one is nearer (a cheap stand-in for
// real HCL block parsing, good enough for an MVP rule engine).
func nearestBlockType(lines []string, i int) string {
	for j := i; j >= 0 && j >= i-12; j-- {
		switch {
		case tfBlockTypeEgress.MatchString(lines[j]):
			return "egress"
		case tfBlockTypeIngress.MatchString(lines[j]):
			return "ingress"
		}
	}
	return "ingress" // default to the more dangerous assumption
}

// withinWindow reports whether re matches any line within +/- window lines of i.
func withinWindow(lines []string, i, window int, re *regexp.Regexp) bool {
	start := i - window
	if start < 0 {
		start = 0
	}
	end := i + window
	if end >= len(lines) {
		end = len(lines) - 1
	}
	for j := start; j <= end; j++ {
		if re.MatchString(lines[j]) {
			return true
		}
	}
	return false
}
