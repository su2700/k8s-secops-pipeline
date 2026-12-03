package findings

import (
	"context"
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

func sample(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile("../../examples/sample-trivy-report.json")
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func parse(t *testing.T, data []byte) Set {
	t.Helper()
	set := make(Set)
	if err := ParseTrivy(context.Background(), data, "", set); err != nil {
		t.Fatal(err)
	}
	return set
}

func TestParseAndDeduplicate(t *testing.T) {
	set := parse(t, sample(t))
	if len(set) != 3 {
		t.Fatalf("got %d distinct findings, want 3", len(set))
	}
	for fingerprint, finding := range set {
		if fingerprint != finding.Fingerprint() {
			t.Errorf("unexpected key for %s", finding.RuleID)
		}
		switch finding.RuleID {
		case "DEMO-VULN-001":
			if finding.Asset != "registry.example.invalid/acorn/demo-web" || finding.Location != "os-packages" ||
				finding.Component != "acorn-lib" || finding.Severity != "CRITICAL" || finding.Occurrences != 2 ||
				!reflect.DeepEqual(finding.FixedVersions, []string{"1.0.2", "1.0.3"}) {
				t.Errorf("unexpected merged vulnerability: %+v", finding)
			}
		case "DEMO-K8S-001":
			if finding.Kind != "misconfiguration" || finding.Component != "Deployment/demo-web" ||
				!reflect.DeepEqual(finding.Lines, []int{18}) {
				t.Errorf("unexpected misconfiguration: %+v", finding)
			}
		}
	}
}

func TestFingerprintMatchesPython(t *testing.T) {
	f := Finding{Asset: "demo<>&/é\x7f😀", RuleID: "RULE", Location: "line\n\u2028", Component: "component\"\\u003c"}
	const want = "4d74ad3bb44dce110dc64e7e46b614d6ff62a963f6f103687da0f0c862e9fa20"
	if got := f.Fingerprint(); got != want {
		t.Errorf("fingerprint = %s, want %s", got, want)
	}
}

func TestPriorityAndOrdering(t *testing.T) {
	exposed := AssetFlags{Exposed: true}
	for _, tc := range []struct {
		severity string
		signals  Signals
		want     string
	}{
		{"HIGH", Signals{AssetFlags: exposed, KnownExploit: true}, "P0"},
		{"HIGH", Signals{FixAvailable: true}, "P1"},
		{"CRITICAL", Signals{}, "P1"},
		{"HIGH", Signals{}, "P2"},
		{"MEDIUM", Signals{AssetFlags: exposed}, "P2"},
		{"LOW", Signals{AssetFlags: exposed, KnownExploit: true}, "Low"},
	} {
		if got := Priority(tc.severity, tc.signals); got != tc.want {
			t.Errorf("Priority(%s, %+v) = %s, want %s", tc.severity, tc.signals, got, tc.want)
		}
	}
	report := BuildReport(parse(t, sample(t)), nil, Context{
		Assets:         map[string]AssetFlags{"registry.example.invalid/acorn/demo-web": exposed},
		KnownExploited: []string{"demo-vuln-001"},
	})
	var got []string
	for _, row := range report.Findings {
		got = append(got, row.Priority)
	}
	if want := []string{"P0", "P1", "Low"}; !reflect.DeepEqual(got, want) {
		t.Errorf("priorities = %v, want %v", got, want)
	}
}

func TestCompareAndReloadBaseline(t *testing.T) {
	ctx := context.Background()
	before, err := ParseBaseline(ctx, sample(t), "")
	if err != nil {
		t.Fatal(err)
	}
	after := parse(t, []byte(`{
		"ArtifactName":"registry.example.invalid/acorn/demo-web:after", "ArtifactType":"container_image",
		"Results":[
			{"Target":"demo-web:after (alpine 3.24.1)", "Class":"os-pkgs",
			 "Vulnerabilities":[{"VulnerabilityID":"DEMO-VULN-001","PkgName":"acorn-lib","InstalledVersion":"1.0.1"}]},
			{"Target":"deploy/demo-web.yaml","Misconfigurations":[{"ID":"DEMO-K8S-003","Status":"FAIL"}]}
		]}`))
	report := BuildReport(after, before, Context{})
	diff := report.Diff()
	if len(diff.New) != 1 || len(diff.StillOpen) != 1 || len(diff.Resolved) != 2 ||
		diff.StillOpen[0].InstalledVersions[0] != "1.0.1" {
		t.Fatalf("unexpected comparison: %+v", diff)
	}
	state, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	baseline, err := ParseBaseline(ctx, state, "")
	if err != nil {
		t.Fatal(err)
	}
	next := BuildReport(after, baseline, Context{}).Diff()
	if len(next.StillOpen) != 2 || len(next.Resolved) != 0 || len(next.New) != 0 {
		t.Fatalf("unexpected next comparison: %+v", next)
	}
}

func TestEmptyOrInvalidTrivyReport(t *testing.T) {
	if got := parse(t, []byte(`{"SchemaVersion":2,"ArtifactName":"demo"}`)); len(got) != 0 {
		t.Fatalf("empty report yielded %d findings", len(got))
	}
	for _, data := range []string{`null`, `{}`, `{"Results":[null]}`, `{"Results":{}}`} {
		if err := ParseTrivy(context.Background(), []byte(data), "", make(Set)); err == nil {
			t.Errorf("accepted invalid report %s", data)
		}
	}
}
