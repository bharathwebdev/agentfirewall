// Package provenance guesses whether a file's most recent change was
// authored by an AI coding agent, using git history as a heuristic signal.
// It is informational only — nothing in agentfirewall blocks a merge based
// on provenance alone, it just tells a reviewer where to look first.
package provenance

import (
	"os/exec"
	"path/filepath"
	"strings"
)

// Status is the provenance guess for a single file.
type Status string

const (
	AgentLikely Status = "agent-likely"
	HumanLikely Status = "human-likely"
	Unknown     Status = "unknown"
)

// agentSignatures are case-insensitive substrings seen in commit author
// names/emails or trailers left by common AI coding tools. This is a
// heuristic, not an attestation — treat it as "worth a second look", not proof.
var agentSignatures = []string{
	"claude", "copilot", "cursor", "codex", "devin", "openai", "chatgpt",
	"codeium", "amazon q", "gemini-code-assist", "gemini code assist",
	"[bot]", "aider", "sweep-ai", "co-authored-by: claude", "co-authored-by: copilot",
}

// For inspects the most recent commit that touched path and returns a
// provenance guess. If the file has no git history (not committed yet,
// or not inside a git repo), it returns Unknown.
//
// It runs git with -C set to the file's own directory and passes only the
// base filename as the pathspec. Without this, `git log -- path` resolves
// against whatever repo contains the scanning process's current working
// directory — silently the wrong repo (or no repo at all) whenever
// agentfirewall is pointed at a path outside of it, e.g.
// `cd tool-dir && agentfirewall scan ../some-other-repo`. That failure mode
// doesn't error, it just returns Unknown for every file, which is easy to
// mistake for "no provenance data exists" instead of "we asked the wrong repo".
func For(path string) Status {
	dir := filepath.Dir(path)
	base := filepath.Base(path)
	out, err := exec.Command("git", "-C", dir, "log", "-1", "--format=%an%n%ae%n%B", "--", base).Output()
	if err != nil {
		return Unknown
	}
	text := strings.ToLower(string(out))
	if text == "" {
		return Unknown
	}
	for _, sig := range agentSignatures {
		if strings.Contains(text, sig) {
			return AgentLikely
		}
	}
	return HumanLikely
}
