package scan

import (
	"os"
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
