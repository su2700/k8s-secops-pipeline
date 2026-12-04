package githubcomment

import (
	"fmt"
	"strings"

	"github.com/su2700/k8s-secops-pipeline/internal/findings"
)

const maxPriorityRows = 10

// Render limits the number and width of details so the comment stays below
// GitHub's length limit even when report fields contain long strings.
func Render(report findings.Report) string {
	var out strings.Builder
	fmt.Fprintf(&out, "%s\n## secgate security report\n\n", marker)
	if report.Comparison {
		out.WriteString("Compared with the scan baseline.\n\n")
	} else {
		out.WriteString("Current findings without a baseline comparison.\n\n")
	}
	out.WriteString("| Status | P0 | P1 | P2 | Low | Total |\n| --- | ---: | ---: | ---: | ---: | ---: |\n")
	for _, status := range []string{"New", "Resolved", "Open"} {
		c := report.Counts[status]
		total := int64(c["P0"]) + int64(c["P1"]) + int64(c["P2"]) + int64(c["Low"])
		fmt.Fprintf(&out, "| %s | %d | %d | %d | %d | %d |\n", status, c["P0"], c["P1"], c["P2"], c["Low"], total)
	}
	shown := 0
	for _, priority := range []string{"P0", "P1"} {
		for _, status := range []string{"New", "Open", "Resolved"} {
			for _, row := range report.Findings {
				if row.Priority != priority || row.Status != status {
					continue
				}
				if shown == 0 {
					out.WriteString("\n### Key affected assets\n\n")
				}
				if shown == maxPriorityRows {
					out.WriteString("- Additional P0/P1 findings are listed in the full report.\n")
					out.WriteString("\nSee the workflow run summary and `secgate-reports` artifact for the full results.\n")
					return out.String()
				}
				shown++
				fmt.Fprintf(&out, "- **%s %s** %s on %s\n", priority, status, safeText(row.RuleID), safeText(row.Asset))
			}
		}
	}
	out.WriteString("\nSee the workflow run summary and `secgate-reports` artifact for the full results.\n")
	return out.String()
}

func safeText(value string) string {
	var out strings.Builder
	for i, r := range value {
		if i >= 200 {
			out.WriteRune('…')
			break
		}
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
			strings.ContainsRune(" /.-_", r) {
			if r != '_' {
				out.WriteRune(r)
				continue
			}
		}
		if r >= 32 {
			fmt.Fprintf(&out, "&#%d;", r)
		}
	}
	return out.String()
}
