// Package githubcomment publishes the secgate summary as a GitHub PR comment.
package githubcomment

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"

	"github.com/su2700/k8s-secops-pipeline/internal/findings"
)

const marker = "<!-- secgate-report -->"

var repositoryName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_.-]+$`)

type Publisher struct {
	Client       *http.Client
	BaseURL      string
	Repository   string
	PR           int
	Token        string
	Author       string
	ExpectedHead string
}

var _ findings.Publisher = Publisher{}

type user struct {
	Login string `json:"login"`
}

type comment struct {
	ID   int64  `json:"id"`
	Body string `json:"body"`
	User user   `json:"user"`
}

func (p Publisher) Publish(ctx context.Context, report findings.Report) error {
	if strings.TrimSpace(p.Token) == "" {
		return errors.New("GITHUB_TOKEN is required to publish a PR comment")
	}
	if !repositoryName.MatchString(p.Repository) || strings.HasSuffix(p.Repository, "/.") ||
		strings.HasSuffix(p.Repository, "/..") || p.PR < 1 {
		return errors.New("publishing requires a valid --repo OWNER/REPO and a positive --pr number")
	}
	repo := "/repos/" + p.Repository
	var pr struct {
		State string `json:"state"`
		Head  struct {
			SHA string `json:"sha"`
		} `json:"head"`
	}
	if err := p.request(ctx, http.MethodGet, fmt.Sprintf("%s/pulls/%d", repo, p.PR), nil, &pr); err != nil {
		return err
	}
	if p.ExpectedHead != "" && (pr.State != "open" || pr.Head.SHA != p.ExpectedHead) {
		return nil
	}

	author := p.Author
	if author == "" {
		var current user
		if err := p.request(ctx, http.MethodGet, "/user", nil, &current); err != nil {
			return fmt.Errorf("identify comment author: %w", err)
		}
		author = current.Login
		if author == "" {
			return errors.New("GitHub did not return the authenticated login")
		}
	}

	path := fmt.Sprintf("%s/issues/%d/comments", repo, p.PR)
	body := struct {
		Body string `json:"body"`
	}{Body: Render(report)}
	for page := 1; ; page++ {
		var comments []comment
		query := fmt.Sprintf("%s?per_page=100&page=%d", path, page)
		if err := p.request(ctx, http.MethodGet, query, nil, &comments); err != nil {
			return err
		}
		for _, candidate := range comments {
			if candidate.ID > 0 && strings.EqualFold(candidate.User.Login, author) &&
				strings.HasPrefix(candidate.Body, marker+"\n") {
				if candidate.Body == body.Body {
					return nil
				}
				return p.request(ctx, http.MethodPatch, fmt.Sprintf("%s/issues/comments/%d", repo, candidate.ID), body, nil)
			}
		}
		if len(comments) < 100 {
			return p.request(ctx, http.MethodPost, path, body, nil)
		}
	}
}

func (p Publisher) request(ctx context.Context, method, path string, body, result any) error {
	var payload io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		payload = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, p.BaseURL+path, payload)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+p.Token)
	req.Header.Set("Accept", "application/vnd.github+json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := p.Client.Do(req)
	if err != nil {
		return fmt.Errorf("GitHub %s request: %w", method, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("GitHub %s %s returned HTTP %d", method, path, resp.StatusCode)
	}
	if result != nil {
		if err := json.NewDecoder(resp.Body).Decode(result); err != nil {
			return fmt.Errorf("decode GitHub %s response: %w", method, err)
		}
	}
	return nil
}
