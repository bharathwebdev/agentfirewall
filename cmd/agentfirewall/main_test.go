package main

import "testing"

func TestSplitArgs_FlagsBeforePath(t *testing.T) {
	flags, paths := splitArgs([]string{"--format=json", "."})
	assertEq(t, flags, []string{"--format=json"})
	assertEq(t, paths, []string{"."})
}

func TestSplitArgs_FlagsAfterPath(t *testing.T) {
	// This is the exact invocation that broke before splitArgs existed:
	// Go's flag.Parse stops at the first non-flag token, so a bare
	// `fs.Parse(os.Args[2:])` would treat "--format=json" as a second path.
	flags, paths := splitArgs([]string{"../goAgents", "--format=json"})
	assertEq(t, flags, []string{"--format=json"})
	assertEq(t, paths, []string{"../goAgents"})
}

func TestSplitArgs_SpaceSeparatedValue(t *testing.T) {
	flags, paths := splitArgs([]string{".", "--fail-on", "critical"})
	assertEq(t, flags, []string{"--fail-on", "critical"})
	assertEq(t, paths, []string{"."})
}

func TestSplitArgs_MultiplePathsAndFlagsInterleaved(t *testing.T) {
	flags, paths := splitArgs([]string{"a", "--diff=main", "b", "--format=sarif", "c"})
	assertEq(t, flags, []string{"--diff=main", "--format=sarif"})
	assertEq(t, paths, []string{"a", "b", "c"})
}

func assertEq(t *testing.T, got, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}
