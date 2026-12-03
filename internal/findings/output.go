package findings

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// Publisher is the integration point for a future DefectDojo adapter.
type Publisher interface {
	Publish(context.Context, Report) error
}

// DryRunPublisher serializes a preview to a local writer.
type DryRunPublisher struct {
	Writer io.Writer
}

var _ Publisher = DryRunPublisher{}

func (p DryRunPublisher) Publish(ctx context.Context, report Report) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return WriteJSON(p.Writer, report)
}

func WriteJSON(w io.Writer, value any) error {
	encoder := json.NewEncoder(w)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	return encoder.Encode(value)
}

func (r Report) Markdown() string {
	var out strings.Builder
	out.WriteString("# Security findings\n\n| Status | P0 | P1 | P2 | Low | Total |\n")
	out.WriteString("| --- | ---: | ---: | ---: | ---: | ---: |\n")
	for _, status := range statuses {
		c := r.Counts[status]
		total := c["P0"] + c["P1"] + c["P2"] + c["Low"]
		fmt.Fprintf(&out, "| %s | %d | %d | %d | %d | %d |\n", status, c["P0"], c["P1"], c["P2"], c["Low"], total)
	}
	for _, status := range statuses {
		count := 0
		for _, row := range r.Findings {
			if row.Status != status || row.Priority == "Low" {
				continue
			}
			count++
			if count == 1 {
				fmt.Fprintf(&out, "\n## %s\n\n", status)
			}
			if count > 5 {
				continue
			}
			parts := []string{}
			for _, part := range []string{row.Asset, row.Location, row.Component} {
				if part != "" {
					parts = append(parts, part)
				}
			}
			fmt.Fprintf(&out, "- **%s** %s on %s (%d occurrences)\n", row.Priority,
				markdownText(row.RuleID), markdownText(strings.Join(parts, " / ")), row.Occurrences)
		}
		if count > 5 {
			fmt.Fprintf(&out, "- %d more in the JSON report.\n", count-5)
		}
	}
	return out.String()
}

func markdownText(value string) string {
	var out strings.Builder
	for _, r := range strings.Join(strings.Fields(value), " ") {
		switch r {
		case '&':
			out.WriteString("&amp;")
		case '<':
			out.WriteString("&lt;")
		case '>':
			out.WriteString("&gt;")
		default:
			if strings.ContainsRune("\\|`*_[]!~@", r) {
				fmt.Fprintf(&out, "&#%d;", r)
			} else {
				out.WriteRune(r)
			}
		}
	}
	return out.String()
}
