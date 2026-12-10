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
// names/emails, or in a "Co-authored-by:" trailer, left by common AI coding
// tools. This is a heuristic, not an attestation — treat it as "worth a
// second look", not proof.
var agentSignatures = []string{
	"claude", "copilot", "cursor", "codex", "devin", "openai", "chatgpt",
	"codeium", "amazon q", "gemini-code-assist", "gemini code assist",
	"[bot]", "aider", "sweep-ai",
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
	lines := strings.Split(string(out), "\n")
	if len(lines) < 2 || (len(lines) == 2 && lines[0] == "" && lines[1] == "") {
		return Unknown
	}

	// Author identity (name + email) is a short, structured field — a
	// substring match here is a real signal (a bot account, or a human who
	// set git config user.name to a tool name).
	identity := strings.ToLower(lines[0] + " " + lines[1])
	for _, sig := range agentSignatures {
		if strings.Contains(identity, sig) {
			return AgentLikely
		}
	}

	// The commit *body*, by contrast, is free-form prose — scanning it for
	// any substring match flags completely normal commits that merely
	// discuss an AI tool by name (e.g. "fixed how we detect OpenAI API
	// keys"), which is exactly what happened the first time this ran
	// against agentfirewall's own history. Only a dedicated trailer line
	// is a deliberate authorship declaration, so that's the only part of
	// the body worth matching against.
	for _, line := range lines[2:] {
		trimmed := strings.ToLower(strings.TrimSpace(line))
		if !strings.HasPrefix(trimmed, "co-authored-by:") {
			continue
		}
		for _, sig := range agentSignatures {
			if strings.Contains(trimmed, sig) {
				return AgentLikely
			}
		}
	}

	return HumanLikely
}
