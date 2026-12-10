// Command agentfirewall is a deploy-time safety gate for AI-agent-authored
// infrastructure changes: Dockerfiles, Terraform, GitHub Actions workflows,
// and Kubernetes manifests. Wire it in as a required CI check and it exits
// non-zero when a change crosses the configured severity threshold, the
// same way a linter blocks a merge today.
package main

import (
	"flag"
	"fmt"
	"os"

	"agentfirewall/internal/report"
	"agentfirewall/internal/scan"
)

func main() {
	if len(os.Args) < 2 || os.Args[1] != "scan" {
		usage()
		os.Exit(2)
	}

	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	format := fs.String("format", "text", "output format: text|json|sarif")
	failOn := fs.String("fail-on", "high", "minimum severity that fails the check: critical|high|medium|low")
	diffBase := fs.String("diff", "", "only scan files changed relative to this git ref (e.g. origin/main)")
	fs.Parse(os.Args[2:])

	paths := fs.Args()

	threshold, err := scan.ParseSeverity(*failOn)
	if err != nil {
		fmt.Fprintln(os.Stderr, "agentfirewall:", err)
		os.Exit(2)
	}

	files, err := scan.CollectFiles(paths, *diffBase)
	if err != nil {
		fmt.Fprintln(os.Stderr, "agentfirewall:", err)
		os.Exit(2)
	}

	findings, err := scan.Run(files)
	if err != nil {
		fmt.Fprintln(os.Stderr, "agentfirewall:", err)
		os.Exit(2)
	}

	switch *format {
	case "json":
		if err := report.JSON(findings, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "agentfirewall:", err)
			os.Exit(2)
		}
	case "sarif":
		if err := report.SARIF(findings, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "agentfirewall:", err)
			os.Exit(2)
		}
	default:
		report.Text(findings, os.Stdout)
	}

	for _, f := range findings {
		if f.Severity >= threshold {
			os.Exit(1)
		}
	}
	os.Exit(0)
}

func usage() {
	fmt.Fprintln(os.Stderr, `agentfirewall — a deploy-time safety gate for agent-authored infra code

usage:
  agentfirewall scan [paths...] [--format=text|json|sarif] [--fail-on=critical|high|medium|low] [--diff=<git-ref>]

examples:
  agentfirewall scan .
  agentfirewall scan --diff=origin/main .
  agentfirewall scan --format=sarif --fail-on=critical . > results.sarif`)
}
