package scan

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestCollectAllFiles_SkipsSymlinkedDirectories reproduces a real crash found
// by running agentfirewall against an actual checked-out repo (goAgents),
// which vendors a dependency containing a symlink to a directory
// (.claude/skills -> ../.agents/skills). filepath.Walk reports a symlink
// via Lstat, so IsDir() is false even when the target is a directory —
// without the symlink skip, CollectFiles tried to os.ReadFile it later and
// failed with "is a directory".
func TestCollectAllFiles_SkipsSymlinkedDirectories(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real-dir")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "Dockerfile"), []byte("FROM ubuntu:latest\nUSER 1000\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "linked-dir")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unsupported on this filesystem: %v", err)
	}

	files, err := CollectFiles([]string{dir}, "")
	if err != nil {
		t.Fatalf("CollectFiles errored on a symlinked directory: %v", err)
	}
	for _, f := range files {
		if filepath.Dir(f) == link {
			t.Errorf("expected the symlinked directory to be skipped, got file from it: %s", f)
		}
	}

	// The real file (reached through its actual, non-symlinked path) should
	// still be picked up — only the symlink itself is skipped.
	found := false
	for _, f := range files {
		if f == filepath.Join(target, "Dockerfile") {
			found = true
		}
	}
	if !found {
		t.Errorf("expected to find the real Dockerfile via its direct path, files were: %v", files)
	}
}

// TestCollectAllFiles_SkipsGitignoredFiles reproduces a real finding from
// scanning an actual open-source checkout (firecrawl): a directory scan of
// "." picked up a developer's local, untracked .env file and flagged a
// value in it. That file is gitignored, so it can never appear in a PR
// diff — the --diff mode CI actually uses would never see it — making it
// pure noise in plain directory-scan mode.
func TestCollectAllFiles_SkipsGitignoredFiles(t *testing.T) {
	repo := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
	}
	run("init", "-q")

	if err := os.WriteFile(filepath.Join(repo, ".gitignore"), []byte(".env\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".env"), []byte("TEST_API_KEY=local-dev-key-123456\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "Dockerfile"), []byte("FROM ubuntu:22.04\nUSER 1000\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Use a path *relative to this test process's own working directory*,
	// not the absolute repo path t.TempDir() hands back directly. The real
	// bug this test guards against only showed up with a relative
	// argument like "../firecrawl": filterGitIgnored ran `git check-ignore`
	// with -C set to the repo root, but fed it paths relative to the
	// *caller's* cwd instead of converting to absolute first, so nothing
	// ever matched and every gitignored file slipped through silently. An
	// absolute-path argument here would never have caught that.
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	relRepo, err := filepath.Rel(cwd, repo)
	if err != nil {
		t.Fatal(err)
	}

	files, err := CollectFiles([]string{relRepo}, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if filepath.Base(f) == ".env" {
			t.Errorf("expected the gitignored .env file to be skipped, got it in: %v", files)
		}
	}
	found := false
	for _, f := range files {
		if filepath.Base(f) == "Dockerfile" {
			found = true
		}
	}
	if !found {
		t.Errorf("expected the tracked Dockerfile to still be scanned, files were: %v", files)
	}
}
