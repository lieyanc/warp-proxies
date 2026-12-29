// release-notes generates the shared Markdown used by stable and dev releases
// and their OTA manifests. For dev builds, run before moving the dev tag to the
// new commit.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

const (
	maxCommits               = 30
	maxReleaseNotesJSONBytes = 56 << 10 // Keep well within the 64 KiB version.json manifest budget.
)

var (
	conventionalCommit = regexp.MustCompile(`^([a-z]+)(\([^)]+\))?(!)?:\s*(.+)$`)
	markdownSpecial    = regexp.MustCompile("[\\\\`*_{}\\[\\]()<>#+.!|~-]")
	stableReleaseTag   = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
)

func git(dir string, args ...string) (string, error) {
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	output, err := cmd.Output()
	return strings.TrimSpace(string(output)), err
}

func escape(text string) string {
	text = strings.ReplaceAll(text, "&", "&amp;")
	return markdownSpecial.ReplaceAllStringFunc(text, func(s string) string { return "\\" + s })
}

func resolvePreviousStableTag(dir, head, version string) (string, string) {
	out, err := git(dir, "tag", "--merged", head, "--sort=-v:refname", "--list", "v*")
	if err != nil || out == "" {
		return "", ""
	}
	current := strings.TrimSpace(version)
	currentWithV := current
	if current != "" && !strings.HasPrefix(current, "v") {
		currentWithV = "v" + current
	}
	for _, line := range strings.Split(out, "\n") {
		tag := strings.TrimSpace(line)
		if !stableReleaseTag.MatchString(tag) {
			continue
		}
		if tag == current || tag == currentWithV {
			continue
		}
		commit, err := git(dir, "rev-parse", "--verify", "refs/tags/"+tag+"^{commit}")
		if err == nil && commit != "" {
			return tag, commit
		}
	}
	return "", ""
}

type commitEntry struct {
	group int
	line  string
}

func renderNotes(heading, version, intro string, entries []commitEntry, truncated bool, changesURL, head, baseURL, buildTime string) string {
	groups := make([][]string, 4)
	for _, e := range entries {
		groups[e.group] = append(groups[e.group], e.line)
	}
	var notes strings.Builder
	fmt.Fprintf(&notes, "## %s\n\n`%s`\n\n%s\n\n", heading, version, intro)
	titles := []string{"✨ Features", "🐛 Fixes", "⚡ Improvements", "🔧 Maintenance & other changes"}
	for i, groupEntries := range groups {
		if len(groupEntries) != 0 {
			fmt.Fprintf(&notes, "### %s\n\n%s\n\n", titles[i], strings.Join(groupEntries, "\n"))
		}
	}
	if truncated {
		fmt.Fprintf(&notes, "Showing the latest %d commits. See the full changelog for all changes.\n\n", len(entries))
	}
	fmt.Fprintf(&notes, "[Full changelog](%s) · [Build commit `%s`](%s/commit/%s)\n", changesURL, head[:7], baseURL, head)
	if stamp, err := time.Parse(time.RFC3339, buildTime); err == nil {
		fmt.Fprintf(&notes, "\nBuilt %s\n", stamp.UTC().Format("2006-01-02 15:04 UTC"))
	}
	return notes.String()
}

func jsonEncodedSize(s string) int {
	b, err := json.Marshal(s)
	if err != nil {
		return len(s)
	}
	return len(b)
}

func generate(dir, channel, repo, version, commit, base, buildTime string) (string, error) {
	if channel == "" {
		channel = "dev"
	}
	if channel != "dev" && channel != "stable" {
		return "", fmt.Errorf("unsupported channel %q: must be dev or stable", channel)
	}
	head, err := git(dir, "rev-parse", "--verify", commit+"^{commit}")
	if err != nil {
		return "", fmt.Errorf("resolve build commit: %w", err)
	}
	var previous, previousTag string
	if base != "" {
		previous, _ = git(dir, "rev-parse", "--verify", base+"^{commit}")
		if trimmed := strings.TrimPrefix(base, "refs/tags/"); channel == "stable" && stableReleaseTag.MatchString(trimmed) {
			previousTag = trimmed
		}
	} else if channel == "dev" {
		previous, _ = git(dir, "rev-parse", "--verify", "refs/tags/dev^{commit}")
	} else {
		previousTag, previous = resolvePreviousStableTag(dir, head, version)
	}
	revision, limit := head, maxCommits+1
	heading := "Development build"
	intro := "Recent commits included in this build."
	if channel == "stable" {
		heading = "Release"
		intro = "Recent commits included in this release."
	}
	baseURL := "https://github.com/" + repo
	changesURL := baseURL + "/commits/" + head
	if previous == head {
		limit = 1
		if channel == "stable" {
			intro = "Rebuild of the current release."
		} else {
			intro = "Rebuild of the current dev revision."
		}
	} else if previous != "" {
		if _, err := git(dir, "merge-base", "--is-ancestor", previous, head); err == nil {
			revision = previous + ".." + head
			if channel == "stable" {
				if previousTag != "" {
					intro = fmt.Sprintf("Changes since `%s`.", previousTag)
				} else {
					intro = "Changes since the previous release."
				}
			} else {
				intro = "Changes since the previous dev build."
			}
			changesURL = baseURL + "/compare/" + previous + "..." + head
		}
	}
	logOutput, err := git(dir, "log", "--format=%H%x00%s", fmt.Sprintf("-n%d", limit), revision, "--")
	if err != nil {
		return "", fmt.Errorf("read commit history: %w", err)
	}
	var rawLines []string
	if logOutput != "" {
		rawLines = strings.Split(logOutput, "\n")
	}
	truncated := len(rawLines) > maxCommits
	if truncated {
		rawLines = rawLines[:maxCommits]
	}
	entries := make([]commitEntry, 0, len(rawLines))
	for _, line := range rawLines {
		sha, subject, ok := strings.Cut(line, "\x00")
		if !ok || len(sha) < 7 {
			continue
		}
		if runes := []rune(subject); len(runes) > 160 {
			subject = string(runes[:160]) + "…"
		}
		group, label := 3, ""
		if match := conventionalCommit.FindStringSubmatch(subject); match != nil {
			switch match[1] {
			case "feat":
				group = 0
			case "fix", "revert":
				group = 1
			case "perf", "refactor", "style":
				group = 2
			}
			if match[2] != "" {
				label = "**" + escape(strings.Trim(match[2], "()")) + ":** "
			}
			if match[3] != "" {
				label = "**Breaking change ·** " + label
			}
			subject = match[4]
		}
		entry := fmt.Sprintf("- %s%s · [`%s`](%s/commit/%s)", label, escape(subject), sha[:7], baseURL, sha)
		entries = append(entries, commitEntry{group: group, line: entry})
	}

	notes := renderNotes(heading, version, intro, entries, truncated, changesURL, head, baseURL, buildTime)
	for len(entries) > 0 && jsonEncodedSize(notes) > maxReleaseNotesJSONBytes {
		entries = entries[:len(entries)-1]
		truncated = true
		notes = renderNotes(heading, version, intro, entries, truncated, changesURL, head, baseURL, buildTime)
	}
	if jsonEncodedSize(notes) > maxReleaseNotesJSONBytes {
		return "", fmt.Errorf("release notes exceed %d byte JSON budget", maxReleaseNotesJSONBytes)
	}
	return notes, nil
}

func main() {
	channel := flag.String("channel", "dev", "release channel (dev or stable)")
	repo := flag.String("repo", "", "GitHub owner/repository")
	version := flag.String("version", "dev", "build version")
	commit := flag.String("commit", "HEAD", "build commit")
	base := flag.String("base", "", "previous revision (defaults to refs/tags/dev for dev, or latest ancestor v* tag for stable)")
	buildTime := flag.String("build-time", "", "RFC3339 build time")
	flag.Parse()
	if !regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`).MatchString(*repo) {
		fmt.Fprintln(os.Stderr, "-repo must be a GitHub owner/repository")
		os.Exit(1)
	}
	notes, err := generate(".", *channel, *repo, *version, *commit, *base, *buildTime)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Print(notes)
}
