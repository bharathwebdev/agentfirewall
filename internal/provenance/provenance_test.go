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
