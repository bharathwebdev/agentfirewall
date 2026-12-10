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
	"strings"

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

	flagArgs, paths := splitArgs(os.Args[2:])
	fs.Parse(flagArgs)
	paths = append(paths, fs.Args()...)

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

// knownFlags lists every flag the scan subcommand accepts, in both the
// single- and double-dash spelling, so splitArgs can recognize them
// regardless of where the user puts them on the command line.
var knownFlags = map[string]bool{
	"-format": true, "--format": true,
	"-fail-on": true, "--fail-on": true,
	"-diff": true, "--diff": true,
}

// splitArgs separates flags from positional path arguments, because Go's
// flag package stops parsing at the first non-flag token — which breaks
// the extremely common `agentfirewall scan . --format=json` invocation
// (path first, flags after) that flag.Parse alone can't handle.
func splitArgs(args []string) (flagArgs, positional []string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		name := a
		if eq := strings.Index(a, "="); eq != -1 {
			name = a[:eq]
		}
		if knownFlags[name] {
			flagArgs = append(flagArgs, a)
			if !strings.Contains(a, "=") && i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
			continue
		}
		positional = append(positional, a)
	}
	return flagArgs, positional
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
