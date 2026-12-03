// Package findings normalizes scanner results and builds comparable reports.
package findings

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"unicode/utf16"
)

const Format = "k8s-secops-findings/v1"

var (
	severities = []string{"UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
	priorities = []string{"P0", "P1", "P2", "Low"}
	statuses   = []string{"New", "Open", "Resolved"}
)

type Finding struct {
	Asset             string   `json:"asset"`
	RuleID            string   `json:"rule_id"`
	Location          string   `json:"location"`
	Component         string   `json:"component"`
	Kind              string   `json:"kind"`
	Severity          string   `json:"severity"`
	Title             string   `json:"title"`
	FixedVersions     []string `json:"fixed_versions"`
	InstalledVersions []string `json:"installed_versions"`
	Lines             []int    `json:"lines"`
	ExploitSignal     bool     `json:"exploit_signal"`
	Occurrences       int      `json:"occurrences"`
}

func (f Finding) Fingerprint() string {
	// Match Python json.dumps defaults, including comma spacing and ASCII escapes.
	var identity strings.Builder
	identity.WriteByte('[')
	for i, value := range []string{f.Asset, f.RuleID, f.Location, f.Component} {
		if i > 0 {
			identity.WriteString(", ")
		}
		var encoded bytes.Buffer
		encoder := json.NewEncoder(&encoded)
		encoder.SetEscapeHTML(false)
		// JSON encoding of a string to a bytes.Buffer cannot fail.
		_ = encoder.Encode(value)
		for _, r := range strings.TrimSuffix(encoded.String(), "\n") {
			if r < 0x7f {
				identity.WriteRune(r)
				continue
			}
			for _, unit := range utf16.Encode([]rune{r}) {
				fmt.Fprintf(&identity, "\\u%04x", unit)
			}
		}
	}
	identity.WriteByte(']')
	return fmt.Sprintf("%x", sha256.Sum256([]byte(identity.String())))
}

type Set map[string]Finding

func (set Set) Add(f Finding) {
	key := f.Fingerprint()
	merged, exists := set[key]
	if !exists {
		set[key] = f
		return
	}
	merged.Occurrences += f.Occurrences
	merged.ExploitSignal = merged.ExploitSignal || f.ExploitSignal
	if slices.Index(severities, f.Severity) > slices.Index(severities, merged.Severity) {
		merged.Severity = f.Severity
	}
	if f.Title != "" && (merged.Title == "" || f.Title < merged.Title) {
		merged.Title = f.Title
	}
	merged.FixedVersions = union(merged.FixedVersions, f.FixedVersions)
	merged.InstalledVersions = union(merged.InstalledVersions, f.InstalledVersions)
	merged.Lines = union(merged.Lines, f.Lines)
	set[key] = merged
}

func union[T cmp.Ordered](left, right []T) []T {
	values := append(append([]T{}, left...), right...)
	slices.Sort(values)
	return slices.Compact(values)
}

type AssetFlags struct {
	Exposed  bool `json:"exposed"`
	Critical bool `json:"critical"`
}

type Context struct {
	Assets         map[string]AssetFlags `json:"assets"`
	KnownExploited []string              `json:"known_exploited"`
}

type Signals struct {
	AssetFlags
	KnownExploit bool `json:"known_exploit"`
	FixAvailable bool `json:"fix_available"`
}

type Row struct {
	Finding
	Fingerprint string  `json:"fingerprint"`
	Status      string  `json:"status"`
	Priority    string  `json:"priority"`
	Signals     Signals `json:"signals"`
}

type Report struct {
	Format     string                    `json:"format"`
	Comparison bool                      `json:"comparison"`
	Counts     map[string]map[string]int `json:"counts"`
	Findings   []Row                     `json:"findings"`
}

func Priority(severity string, signals Signals) string {
	sensitive := signals.Exposed || signals.Critical
	actionable := signals.KnownExploit || signals.FixAvailable || sensitive
	switch {
	case (severity == "CRITICAL" || severity == "HIGH") && signals.KnownExploit && sensitive:
		return "P0"
	case severity == "CRITICAL" || (severity == "HIGH" && actionable):
		return "P1"
	case severity == "HIGH" || (severity == "MEDIUM" && actionable):
		return "P2"
	default:
		return "Low"
	}
}

func BuildReport(current, baseline Set, config Context) Report {
	report := Report{
		Format: Format, Comparison: baseline != nil, Findings: []Row{},
		Counts: make(map[string]map[string]int, len(statuses)),
	}
	for _, status := range statuses {
		report.Counts[status] = map[string]int{"P0": 0, "P1": 0, "P2": 0, "Low": 0}
	}
	exploited := make(map[string]bool, len(config.KnownExploited))
	for _, id := range config.KnownExploited {
		exploited[strings.ToUpper(strings.TrimSpace(id))] = true
	}

	add := func(key string, f Finding, status string) {
		signals := Signals{
			AssetFlags:   config.Assets[f.Asset],
			KnownExploit: f.ExploitSignal || exploited[strings.ToUpper(f.RuleID)],
			FixAvailable: len(f.FixedVersions) > 0,
		}
		priority := Priority(f.Severity, signals)
		report.Counts[status][priority]++
		report.Findings = append(report.Findings, Row{f, key, status, priority, signals})
	}
	for key, f := range current {
		status := "Open"
		if _, exists := baseline[key]; baseline != nil && !exists {
			status = "New"
		}
		add(key, f, status)
	}
	for key, f := range baseline {
		if _, exists := current[key]; !exists {
			add(key, f, "Resolved")
		}
	}
	slices.SortFunc(report.Findings, func(a, b Row) int {
		for _, order := range []int{
			cmp.Compare(slices.Index(priorities, a.Priority), slices.Index(priorities, b.Priority)),
			cmp.Compare(slices.Index(severities, b.Severity), slices.Index(severities, a.Severity)),
			cmp.Compare(a.Asset, b.Asset), cmp.Compare(a.RuleID, b.RuleID),
			cmp.Compare(a.Location, b.Location), cmp.Compare(a.Component, b.Component),
		} {
			if order != 0 {
				return order
			}
		}
		return 0
	})
	return report
}

// Diff exposes the comparison as named groups without changing the state schema.
type Diff struct {
	Resolved  []Row `json:"resolved"`
	StillOpen []Row `json:"still_open"`
	New       []Row `json:"new"`
}

func (r Report) Diff() Diff {
	diff := Diff{Resolved: []Row{}, StillOpen: []Row{}, New: []Row{}}
	for _, row := range r.Findings {
		switch row.Status {
		case "Resolved":
			diff.Resolved = append(diff.Resolved, row)
		case "Open":
			diff.StillOpen = append(diff.StillOpen, row)
		case "New":
			diff.New = append(diff.New, row)
		}
	}
	return diff
}
