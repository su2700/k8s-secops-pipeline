package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/su2700/k8s-secops-pipeline/internal/findings"
	"github.com/su2700/k8s-secops-pipeline/internal/githubcomment"
)

func githubPublisher() githubcomment.Publisher {
	return githubcomment.Publisher{
		BaseURL: "https://api.github.com",
		Client: &http.Client{
			Timeout:       15 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

func publishPR(ctx context.Context, args []string, stdout, stderr io.Writer, publisher githubcomment.Publisher) error {
	flags := flag.NewFlagSet("secgate publish-pr", flag.ContinueOnError)
	flags.SetOutput(stderr)
	reportPath := flags.String("report-json", "", "normalized findings.json path")
	send := flags.Bool("publish", false, "send the comment to GitHub (default is local preview)")
	flags.StringVar(&publisher.Repository, "repo", os.Getenv("GITHUB_REPOSITORY"), "repository in OWNER/REPO form")
	flags.IntVar(&publisher.PR, "pr", 0, "pull request number")
	flags.StringVar(&publisher.Author, "author", "", "override the comment author for a GitHub App token")
	flags.StringVar(&publisher.ExpectedHead, "head-sha", "", "skip publication if this is no longer the open PR head")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if *reportPath == "" || flags.NArg() != 0 {
		return errors.New("publish-pr requires --report-json and accepts no positional arguments")
	}
	if *send {
		publisher.Token = strings.TrimSpace(os.Getenv("GITHUB_TOKEN"))
		if publisher.Token == "" {
			return errors.New("GITHUB_TOKEN is required to publish a PR comment")
		}
	}

	file, err := os.Open(*reportPath)
	if err != nil {
		return err
	}
	defer file.Close()
	const maxReportBytes = 32 << 20
	data, err := io.ReadAll(io.LimitReader(file, maxReportBytes+1))
	if err != nil {
		return err
	}
	if len(data) > maxReportBytes {
		return errors.New("report exceeds 32 MiB")
	}
	var report findings.Report
	if err := json.Unmarshal(data, &report); err != nil {
		return fmt.Errorf("decode findings report: %w", err)
	}
	if report.Format != findings.Format || report.Counts == nil || report.Findings == nil {
		return errors.New("expected a normalized secgate findings report")
	}

	if !*send {
		_, err := io.WriteString(stdout, githubcomment.Render(report))
		return err
	}

	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	return publisher.Publish(ctx, report)
}
