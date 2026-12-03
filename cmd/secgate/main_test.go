package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/su2700/k8s-secops-pipeline/internal/findings"
)

func TestRunWritesCompatibleStateAndDiff(t *testing.T) {
	sample := "../../examples/sample-trivy-report.json"
	dir := t.TempDir()
	state := filepath.Join(dir, "state.json")
	md := filepath.Join(dir, "report.md")
	diff := filepath.Join(dir, "diff.json")
	ctx := context.Background()

	var summary bytes.Buffer
	if err := run(ctx, []string{sample, "--out-json", state, "--critical", "registry.example.invalid/acorn/demo-web"},
		&summary, io.Discard); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(summary.String(), "| Open | 0 | 2 | 0 | 1 | 3 |") {
		t.Fatalf("unexpected Markdown:\n%s", summary.String())
	}
	if err := run(ctx, []string{"--baseline", state, "--out-json", filepath.Join(dir, "next.json"),
		sample, "--out-md", md, "--out-diff", diff}, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(diff)
	if err != nil {
		t.Fatal(err)
	}
	var groups findings.Diff
	if err := json.Unmarshal(data, &groups); err != nil {
		t.Fatal(err)
	}
	if len(groups.Resolved) != 0 || len(groups.StillOpen) != 3 || len(groups.New) != 0 {
		t.Fatalf("unexpected grouped diff: %+v", groups)
	}
	if _, err := os.Stat(md); err != nil {
		t.Fatal(err)
	}
}

func TestRunRefusesToOverwriteInput(t *testing.T) {
	sample := "../../examples/sample-trivy-report.json"
	err := run(context.Background(), []string{sample, "--out-json", sample}, io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "distinct paths") {
		t.Fatalf("expected path collision error, got %v", err)
	}
}
