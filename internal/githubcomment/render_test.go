package githubcomment

import (
	"strings"
	"testing"

	"github.com/su2700/k8s-secops-pipeline/internal/findings"
)

func TestRenderBoundsAndEscapesReportContent(t *testing.T) {
	value := "@everyone </details> " + strings.Repeat("💡@", 70_000)
	row := findings.Row{
		Finding: findings.Finding{Asset: value, RuleID: value}, Priority: "P1", Status: "New",
	}
	report := findings.Report{Findings: []findings.Row{
		{Finding: findings.Finding{Asset: "low-priority"}, Priority: "Low", Status: "New"},
	}}
	for range 50 {
		report.Findings = append(report.Findings, row)
	}
	report.Findings = append(report.Findings, findings.Row{
		Finding: findings.Finding{Asset: "top-priority", RuleID: "DEMO"}, Priority: "P0", Status: "Open",
	})
	body := Render(report)
	if len(body) >= 65_536 || strings.Contains(body, "@everyone") || strings.Contains(body, "</details>") ||
		strings.Contains(body, "low-priority") {
		t.Fatalf("unexpected rendered comment of %d bytes", len(body))
	}
	if !strings.Contains(body, "top-priority") || !strings.Contains(body, "Additional P0/P1") ||
		strings.Count(body, "- **") != 10 {
		t.Fatal("expected up to ten P0/P1 findings in the rendered comment")
	}
}
