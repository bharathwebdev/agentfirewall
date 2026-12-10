package provenance

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func runGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, out)
	}
}

// TestFor_ResolvesAgainstTheFilesOwnRepo reproduces a real bug found by
// running agentfirewall against a sibling repo (`cd agentfirewall && ./agentfirewall
// scan ../goAgents`): a plain `git log -- path` without -C resolves against
// whatever repo contains the *process's* working directory, not the file's
// own repo. That silently returned Unknown for every single finding across
// an entire real scan instead of erroring, which is why this needs an
// explicit regression test rather than relying on manual inspection.
func TestFor_ResolvesAgainstTheFilesOwnRepo(t *testing.T) {
	repo := t.TempDir()
	runGit(t, repo, "init", "-q")
	runGit(t, repo, "config", "user.email", "test@example.com")
	runGit(t, repo, "config", "user.name", "Test User")

	target := filepath.Join(repo, "main.tf")
	if err := os.WriteFile(target, []byte("resource \"x\" {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "main.tf")
	runGit(t, repo, "commit", "-q", "-m", "add main.tf")

	// The regression: this test process's own working directory is
	// somewhere inside the agentfirewall module, a *different* repo than
	// the one we just created in a temp dir. Without -C scoped to the
	// target file's own directory, git would look for "main.tf" inside
	// agentfirewall's repo (where it doesn't exist) and silently report
	// no history.
	got := For(target)
	if got != HumanLikely {
		t.Errorf("For(%q) = %q, want %q (git history exists in the file's own repo, just not the scanning process's repo)", target, got, HumanLikely)
	}
}

// TestFor_ProseMentioningAToolNameIsNotAgentLikely reproduces a real false
// positive found by dogfooding: a commit by a normal human author whose
// *message* happened to describe a bug fix mentioning "OpenAI" in prose
// ("the name of a secret, not its value: secret: \"OPENAI_API_KEY\"") was
// tagged agent-likely. The commit body is free-form prose, not a
// structured field — scanning all of it for any tool-name substring flags
// completely ordinary commits that merely discuss AI tools by name.
func TestFor_ProseMentioningAToolNameIsNotAgentLikely(t *testing.T) {
	repo := t.TempDir()
	runGit(t, repo, "init", "-q")
	runGit(t, repo, "config", "user.email", "dev@example.com")
	runGit(t, repo, "config", "user.name", "A Human Developer")

	target := filepath.Join(repo, "secrets.go")
	if err := os.WriteFile(target, []byte("package scan\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "secrets.go")
	runGit(t, repo, "commit", "-q", "-m", "Stop flagging secret: \"OPENAI_API_KEY\" as a literal, it's just a name")

	got := For(target)
	if got != HumanLikely {
		t.Errorf("For(%q) = %q, want %q (mentioning a tool name in prose isn't an authorship signal)", target, got, HumanLikely)
	}
}

// TestFor_CoAuthoredByTrailerIsAgentLikely makes sure the fix above didn't
// overcorrect: a real, deliberate "Co-authored-by:" trailer naming a tool
// is a genuine structured signal and must still be caught.
func TestFor_CoAuthoredByTrailerIsAgentLikely(t *testing.T) {
	repo := t.TempDir()
	runGit(t, repo, "init", "-q")
	runGit(t, repo, "config", "user.email", "dev@example.com")
	runGit(t, repo, "config", "user.name", "A Human Developer")

	target := filepath.Join(repo, "handler.go")
	if err := os.WriteFile(target, []byte("package api\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "handler.go")
	runGit(t, repo, "commit", "-q", "-m", "Add handler\n\nCo-authored-by: Claude <noreply@anthropic.com>")

	got := For(target)
	if got != AgentLikely {
		t.Errorf("For(%q) = %q, want %q (a real Co-authored-by trailer)", target, got, AgentLikely)
	}
}

// TestFor_BotAuthorIdentityIsAgentLikely confirms the author-identity path
// still works — a bot account's name/email is a structured field, not
// prose, so a substring match there stays a real signal.
func TestFor_BotAuthorIdentityIsAgentLikely(t *testing.T) {
	repo := t.TempDir()
	runGit(t, repo, "init", "-q")
	runGit(t, repo, "config", "user.email", "41898282+github-actions[bot]@users.noreply.github.com")
	runGit(t, repo, "config", "user.name", "github-actions[bot]")

	target := filepath.Join(repo, "deploy.yml")
	if err := os.WriteFile(target, []byte("name: deploy\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "deploy.yml")
	runGit(t, repo, "commit", "-q", "-m", "chore: auto-update deploy config")

	got := For(target)
	if got != AgentLikely {
		t.Errorf("For(%q) = %q, want %q (bot author identity)", target, got, AgentLikely)
	}
}

func TestFor_UnknownOutsideAnyRepo(t *testing.T) {
	dir := t.TempDir() // deliberately not a git repo
	target := filepath.Join(dir, "main.tf")
	if err := os.WriteFile(target, []byte("resource \"x\" {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := For(target); got != Unknown {
		t.Errorf("For(%q) = %q, want %q", target, got, Unknown)
	}
}
