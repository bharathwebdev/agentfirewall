package scan

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"agentfirewall/internal/provenance"
)

var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true,
	".terraform": true, "dist": true, "build": true,
}

// CollectFiles resolves the CLI's path/diff arguments into a concrete list of
// files to scan. When diffBase is set, it narrows to files changed relative
// to that git ref — the mode a CI check actually runs in.
func CollectFiles(paths []string, diffBase string) ([]string, error) {
	if diffBase != "" {
		return collectChangedFiles(paths, diffBase)
	}
	return collectAllFiles(paths)
}

func collectAllFiles(paths []string) ([]string, error) {
	if len(paths) == 0 {
		paths = []string{"."}
	}
	var out []string
	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			out = append(out, p)
			continue
		}
		err = filepath.Walk(p, func(path string, info os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			if info.IsDir() {
				if skipDirs[info.Name()] {
					return filepath.SkipDir
				}
				return nil
			}
			// Skip symlinks outright: filepath.Walk reports them via
			// Lstat, so a symlink to a directory shows up here with
			// IsDir()==false — reading it as a file then fails with
			// "is a directory". Not following symlinks also avoids
			// walking outside the scan root or looping on a cycle.
			if info.Mode()&os.ModeSymlink != 0 {
				return nil
			}
			if looksBinary(path) {
				return nil
			}
			out = append(out, path)
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return filterGitIgnored(out), nil
}

// filterGitIgnored drops files that are gitignored — found by running
// agentfirewall against a real local checkout of firecrawl, where a
// directory scan of "." picked up a developer's local, untracked .env file
// and flagged a "local-firecrawl-key" value in it. That file can never
// appear in a PR diff (the --diff mode CI actually uses never sees
// untracked/ignored files), so flagging it in plain directory-scan mode is
// pure noise, not signal. Falls back to no filtering if the path isn't
// inside a git repo at all.
func filterGitIgnored(files []string) []string {
	if len(files) == 0 {
		return files
	}
	absFirst, err := filepath.Abs(files[0])
	if err != nil {
		return files
	}
	root, err := exec.Command("git", "-C", filepath.Dir(absFirst), "rev-parse", "--show-toplevel").Output()
	if err != nil {
		return files
	}
	repoRoot := strings.TrimSpace(string(root))

	// git check-ignore resolves stdin paths relative to -C's directory
	// (repoRoot here), not the calling process's own working directory —
	// so every path fed in and read back out must be absolute to avoid
	// silently mismatching against a relative path built from wherever
	// agentfirewall itself happened to be invoked from.
	absFiles := make([]string, len(files))
	for i, f := range files {
		a, err := filepath.Abs(f)
		if err != nil {
			return files
		}
		absFiles[i] = a
	}

	cmd := exec.Command("git", "-C", repoRoot, "check-ignore", "--stdin", "-z")
	cmd.Stdin = strings.NewReader(strings.Join(absFiles, "\x00"))
	out, _ := cmd.Output() // exit 1 just means "none ignored", not an error
	if len(out) == 0 {
		return files
	}

	ignored := map[string]bool{}
	for _, p := range strings.Split(string(out), "\x00") {
		if p != "" {
			ignored[p] = true
		}
	}

	var kept []string
	for i, f := range files {
		if !ignored[absFiles[i]] {
			kept = append(kept, f)
		}
	}
	return kept
}

func collectChangedFiles(paths []string, diffBase string) ([]string, error) {
	cmd := exec.Command("git", "diff", "--name-only", "--diff-filter=ACMR", diffBase)
	outBytes, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git diff against %q failed: %w", diffBase, err)
	}
	var changed []string
	for _, line := range strings.Split(string(outBytes), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if _, err := os.Stat(line); err != nil {
			continue // deleted file, nothing to scan
		}
		if !underAnyPath(line, paths) {
			continue
		}
		if looksBinary(line) {
			continue
		}
		changed = append(changed, line)
	}
	return changed, nil
}

func underAnyPath(file string, paths []string) bool {
	if len(paths) == 0 {
		return true
	}
	for _, p := range paths {
		if p == "." || strings.HasPrefix(file, strings.TrimPrefix(p, "./")) {
			return true
		}
	}
	return false
}

var binaryExt = map[string]bool{
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".pdf": true,
	".zip": true, ".gz": true, ".tar": true, ".ico": true, ".woff": true,
	".woff2": true, ".ttf": true, ".exe": true, ".so": true, ".dylib": true,
}

func looksBinary(path string) bool {
	return binaryExt[strings.ToLower(filepath.Ext(path))]
}

// Run scans the resolved file list with every applicable rule set, tags each
// finding with a provenance guess, and returns them worst-severity-first.
func Run(files []string) ([]Finding, error) {
	var all []Finding

	for _, f := range files {
		base := filepath.Base(f)
		ext := strings.ToLower(filepath.Ext(f))

		switch {
		case base == "Dockerfile" || strings.HasPrefix(base, "Dockerfile."):
			fs, err := ScanDockerfile(f)
			if err != nil {
				return nil, err
			}
			all = append(all, fs...)

		case ext == ".tf":
			fs, err := ScanTerraform(f)
			if err != nil {
				return nil, err
			}
			all = append(all, fs...)

		case (ext == ".yml" || ext == ".yaml") && isWorkflowPath(f):
			fs, err := ScanWorkflow(f)
			if err != nil {
				return nil, err
			}
			all = append(all, fs...)

		case ext == ".yml" || ext == ".yaml":
			if looksLikeK8sManifest(f) {
				fs, err := ScanKubernetes(f)
				if err != nil {
					return nil, err
				}
				all = append(all, fs...)
			}
		}

		if isTextLikely(ext) {
			fs, err := ScanForSecrets(f)
			if err != nil {
				return nil, err
			}
			all = append(all, fs...)
		}
	}

	annotateProvenance(all)
	for i := range all {
		all[i].SeverityStr = all[i].Severity.String()
	}
	sortFindings(all)
	return all, nil
}

// annotateProvenance tags each finding with a provenance guess, caching the
// git lookup per file so a file with five findings only costs one git call.
func annotateProvenance(findings []Finding) {
	cache := map[string]provenance.Status{}
	for i := range findings {
		f := &findings[i]
		st, ok := cache[f.File]
		if !ok {
			st = provenance.For(f.File)
			cache[f.File] = st
		}
		f.Provenance = st
	}
}

func isWorkflowPath(path string) bool {
	return strings.Contains(filepath.ToSlash(path), ".github/workflows/")
}

func looksLikeK8sManifest(path string) bool {
	raw, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	content := string(raw)
	return strings.Contains(content, "apiVersion:") && strings.Contains(content, "kind:")
}

func isTextLikely(ext string) bool {
	return !binaryExt[ext]
}

func sortFindings(findings []Finding) {
	sort.SliceStable(findings, func(i, j int) bool {
		if findings[i].Severity != findings[j].Severity {
			return findings[i].Severity > findings[j].Severity
		}
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
		}
		return findings[i].Line < findings[j].Line
	})
}
