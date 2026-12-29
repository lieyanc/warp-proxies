package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestGenerateDevHistory(t *testing.T) {
	dir := t.TempDir()
	run := func(args ...string) string {
		t.Helper()
		output, err := git(dir, args...)
		if err != nil {
			t.Fatalf("git %v: %v", args, err)
		}
		return output
	}
	run("init")
	run("config", "user.name", "Release Test")
	run("config", "user.email", "test@example.com")
	run("config", "commit.gpgsign", "false")
	run("config", "tag.gpgsign", "false")
	run("commit", "--allow-empty", "-m", "chore: previous release")
	previous := run("rev-parse", "HEAD")
	run("tag", "dev")
	run("commit", "--allow-empty", "-m", "feat(ota): show [notes] <script> &copy;")
	run("commit", "--allow-empty", "-m", "fix: preserve `commit` links")
	run("commit", "--allow-empty", "-m", "perf(engine): tighten buffer pooling")
	head := run("rev-parse", "HEAD")

	generateNotes := func(base string) string {
		t.Helper()
		notes, err := generate(dir, "dev", "owner/repo", "dev-0001-20261229-"+head[:7], "HEAD", base, "2026-12-29T01:02:03Z")
		if err != nil {
			t.Fatal(err)
		}
		return notes
	}

	notes := generateNotes("refs/tags/dev")
	for _, want := range []string{
		"### ✨ Features",
		"### 🐛 Fixes",
		"### ⚡ Improvements",
		"**ota:** show \\[notes\\] \\<script\\> &amp;copy;",
		"preserve \\`commit\\` links",
		"**engine:** tighten buffer pooling",
		"/commit/" + head,
		"/compare/" + previous + "..." + head,
		"Built 2026-12-29 01:02 UTC",
	} {
		if !strings.Contains(notes, want) {
			t.Errorf("notes missing %q:\n%s", want, notes)
		}
	}
	if strings.Contains(notes, "previous release") {
		t.Fatal("included a commit from the previous release")
	}
	if first := generateNotes("refs/tags/missing"); !strings.Contains(first, "Recent commits") || !strings.Contains(first, "previous release") {
		t.Fatalf("first release must fall back to recent history: %s", first)
	}
	if rebuild := generateNotes("HEAD"); !strings.Contains(rebuild, "Rebuild") || strings.Contains(rebuild, "### ✨ Features") {
		t.Fatalf("a rebuild must show only its current commit: %s", rebuild)
	}

	// Rewritten dev history must not produce an invalid comparison range.
	run("checkout", "--orphan", "rewritten")
	run("commit", "--allow-empty", "-m", "feat!: new history")
	if rewritten := generateNotes("refs/tags/dev"); !strings.Contains(rewritten, "Recent commits") || strings.Contains(rewritten, "/compare/") || !strings.Contains(rewritten, "**Breaking change ·**") {
		t.Fatalf("non-ancestor baseline must fall back to history: %s", rewritten)
	}

	for range maxCommits {
		run("commit", "--allow-empty", "-m", "fix: "+strings.Repeat("&", 300))
	}
	bounded := generateNotes("refs/tags/dev")
	if !strings.Contains(bounded, "Showing the latest 30 commits") || strings.Contains(bounded, "new history") {
		t.Fatal("long history was not capped")
	}
	payload, err := json.Marshal(map[string]string{"release_notes": bounded})
	if err != nil || len(payload) > 64<<10 {
		t.Fatalf("notes exceed 64 KiB manifest limit: %d bytes, %v", len(payload), err)
	}
}

func TestGenerateStableHistory(t *testing.T) {
	dir := t.TempDir()
	run := func(args ...string) string {
		t.Helper()
		output, err := git(dir, args...)
		if err != nil {
			t.Fatalf("git %v: %v", args, err)
		}
		return output
	}
	run("init")
	run("config", "user.name", "Release Test")
	run("config", "user.email", "test@example.com")
	run("config", "commit.gpgsign", "false")
	run("config", "tag.gpgsign", "false")

	run("commit", "--allow-empty", "-m", "feat: initial stable release")
	firstSHA := run("rev-parse", "HEAD")
	run("tag", "v1.0.0")

	firstNotes, err := generate(dir, "stable", "owner/repo", "v1.0.0", "HEAD", "", "2026-12-29T01:02:03Z")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"## Release\n\n`v1.0.0`",
		"Recent commits included in this release.",
		"### ✨ Features",
		"initial stable release",
		"/commits/" + firstSHA,
	} {
		if !strings.Contains(firstNotes, want) {
			t.Errorf("first stable notes missing %q:\n%s", want, firstNotes)
		}
	}

	// Prerelease tag between v1.0.0 and v1.1.0 must be skipped in favor of v1.0.0.
	run("commit", "--allow-empty", "-m", "feat(ota): unified SHA256SUMS")
	run("tag", "v1.1.0-rc.1")
	run("commit", "--allow-empty", "-m", "fix(ui): base-ui focus restoration")
	headSHA := run("rev-parse", "HEAD")
	run("tag", "v1.1.0")

	stableNotes, err := generate(dir, "stable", "owner/repo", "v1.1.0", "HEAD", "", "2026-12-29T03:04:05Z")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"## Release\n\n`v1.1.0`",
		"Changes since `v1.0.0`.",
		"### ✨ Features",
		"**ota:** unified SHA256SUMS",
		"### 🐛 Fixes",
		"**ui:** base\\-ui focus restoration",
		"/compare/" + firstSHA + "..." + headSHA,
		"/commit/" + headSHA,
		"Built 2026-12-29 03:04 UTC",
	} {
		if !strings.Contains(stableNotes, want) {
			t.Errorf("stable notes missing %q:\n%s", want, stableNotes)
		}
	}
	if strings.Contains(stableNotes, "initial stable release") {
		t.Fatalf("stable notes included commit from previous stable tag:\n%s", stableNotes)
	}

	// Rebuild tag on same commit produces single-commit rebuild summary.
	run("tag", "v1.1.1")
	rebuildNotes, err := generate(dir, "stable", "owner/repo", "v1.1.1", "HEAD", "", "2026-12-29T04:05:06Z")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rebuildNotes, "Rebuild of the current release.") || strings.Contains(rebuildNotes, "unified SHA256SUMS") {
		t.Fatalf("expected single-commit rebuild summary, got:\n%s", rebuildNotes)
	}

	if _, err := generate(dir, "nightly", "owner/repo", "v1.1.1", "HEAD", "", ""); err == nil {
		t.Fatal("expected unsupported channel to return error")
	}
}
