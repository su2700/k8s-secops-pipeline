package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/su2700/k8s-secops-pipeline/internal/findings"
	"github.com/su2700/k8s-secops-pipeline/internal/githubcomment"
)

func commentReport(t *testing.T) string {
	t.Helper()
	report := findings.Report{
		Format: findings.Format, Comparison: true,
		Counts: map[string]map[string]int{"New": {"P0": 1}, "Resolved": {"P1": 1}},
		Findings: []findings.Row{
			{Finding: findings.Finding{RuleID: "K8S001", Asset: "demo/web"}, Status: "New", Priority: "P0"},
			{Finding: findings.Finding{RuleID: "K8S002", Asset: "demo/api"}, Status: "Resolved", Priority: "P1"},
		},
	}
	data, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "findings.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestPublishPRComment(t *testing.T) {
	for _, tc := range []struct {
		name      string
		existing  bool
		wantWrite string
	}{
		{"create", false, "POST /repos/demo/project/issues/42/comments"},
		{"update", true, "PATCH /repos/demo/project/issues/comments/7"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("GITHUB_TOKEN", "test-token")
			const base = "/repos/demo/project"
			const marker = "<!-- secgate-report -->"
			var requests []string
			ownBody := marker + "\nPrevious report"
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer test-token" {
					t.Error("missing mock bearer token")
				}
				requests = append(requests, r.Method+" "+r.URL.Path)
				switch {
				case r.Method == http.MethodGet && r.URL.Path == base+"/pulls/42":
					io.WriteString(w, `{"state":"open","head":{"sha":"current-head"}}`)
				case r.Method == http.MethodGet && r.URL.Path == base+"/issues/42/comments":
					if tc.existing && r.URL.Query().Get("page") == "1" {
						rows := make([]map[string]any, 100)
						for i := range rows {
							rows[i] = map[string]any{"id": 100 + i, "body": marker + "\nOther author",
								"user": map[string]string{"login": "unrelated"}}
						}
						json.NewEncoder(w).Encode(rows)
						return
					}
					rows := []map[string]any{{"id": 9, "body": marker + "\nOther author",
						"user": map[string]string{"login": "unrelated"}}}
					if tc.existing || ownBody != marker+"\nPrevious report" {
						rows = append(rows, map[string]any{"id": 7, "body": ownBody,
							"user": map[string]string{"login": "github-actions[bot]"}})
					}
					json.NewEncoder(w).Encode(rows)
				case r.Method+" "+r.URL.Path == tc.wantWrite:
					var payload struct{ Body string }
					if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
						t.Errorf("decode comment: %v", err)
					}
					for _, expected := range []string{marker, "| New | 1 |", "| Resolved | 0 | 1 |", "demo/web", "demo/api"} {
						if !strings.Contains(payload.Body, expected) {
							t.Errorf("comment missing %q", expected)
						}
					}
					ownBody = payload.Body
					if r.Method == http.MethodPost {
						w.WriteHeader(http.StatusCreated)
					}
				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL)
					http.NotFound(w, r)
				}
			}))
			defer server.Close()

			publisher := githubcomment.Publisher{BaseURL: server.URL, Client: server.Client()}
			args := []string{"--report-json", commentReport(t), "--publish", "--repo", "demo/project",
				"--pr", "42", "--author", "github-actions[bot]", "--head-sha", "current-head"}
			for range 2 {
				if err := publishPR(context.Background(), args, io.Discard, io.Discard, publisher); err != nil {
					t.Fatal(err)
				}
			}
			list := "GET " + base + "/issues/42/comments"
			get := "GET " + base + "/pulls/42"
			want := []string{get, list, tc.wantWrite, get, list}
			if tc.existing {
				want = []string{get, list, list, tc.wantWrite, get, list, list}
			}
			if !reflect.DeepEqual(requests, want) {
				t.Errorf("requests = %v, want %v", requests, want)
			}
		})
	}
}

func TestPublishPRMissingTokenAndDryRun(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("missing-token protection and dry-run must not make HTTP requests")
		http.NotFound(w, r)
	}))
	defer server.Close()
	publisher := githubcomment.Publisher{Client: server.Client(), BaseURL: server.URL}
	t.Setenv("GITHUB_TOKEN", "")
	args := []string{"--report-json", commentReport(t), "--repo", "demo/project", "--pr", "42"}
	if err := publishPR(context.Background(), append(args, "--publish"), io.Discard, io.Discard,
		publisher); err == nil || !strings.Contains(err.Error(), "GITHUB_TOKEN") {
		t.Fatalf("expected missing-token error, got %v", err)
	}

	t.Setenv("GITHUB_TOKEN", "unused-token")
	var preview bytes.Buffer
	if err := publishPR(context.Background(), args, &preview, io.Discard, publisher); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(preview.String(), "<!-- secgate-report -->\n") || !strings.Contains(preview.String(), "demo/web") {
		t.Fatalf("unexpected preview: %s", preview.String())
	}
}

func TestPublishPRSkipsStaleHead(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "test-token")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/repos/demo/project/pulls/42" {
			t.Errorf("unexpected request for stale head: %s %s", r.Method, r.URL)
			http.NotFound(w, r)
			return
		}
		io.WriteString(w, `{"state":"open","head":{"sha":"newer-head"}}`)
	}))
	defer server.Close()
	publisher := githubcomment.Publisher{Client: server.Client(), BaseURL: server.URL}
	args := []string{"--report-json", commentReport(t), "--repo", "demo/project", "--pr", "42",
		"--publish", "--head-sha", "old-head"}
	if err := publishPR(context.Background(), args, io.Discard, io.Discard, publisher); err != nil {
		t.Fatal(err)
	}
}

func TestPublishPRUsesAuthenticatedAuthor(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "test-token")
	var updated bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /repos/demo/project/pulls/42":
			io.WriteString(w, `{"state":"open"}`)
		case "GET /user":
			io.WriteString(w, `{"login":"maintainer"}`)
		case "GET /repos/demo/project/issues/42/comments":
			io.WriteString(w, `[
				{"id":7,"body":"<!-- secgate-report -->\nAnother author's report","user":{"login":"other"}},
				{"id":8,"body":"<!-- secgate-report -->\nMy previous report","user":{"login":"maintainer"}}
			]`)
		case "PATCH /repos/demo/project/issues/comments/8":
			updated = true
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
			http.NotFound(w, r)
		}
	}))
	publisher := githubcomment.Publisher{BaseURL: server.URL, Client: server.Client()}
	args := []string{"--report-json", commentReport(t), "--publish", "--repo", "demo/project", "--pr", "42"}
	err := publishPR(context.Background(), args, io.Discard, io.Discard, publisher)
	server.Close()
	if err != nil {
		t.Fatal(err)
	}
	if !updated {
		t.Fatal("expected to update the authenticated author's comment")
	}
}
