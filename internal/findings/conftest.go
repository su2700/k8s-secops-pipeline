package findings

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

var conftestRule = regexp.MustCompile(`^\[([A-Za-z0-9][A-Za-z0-9_.-]*)\]`)

type conftestResult struct {
	Filename  string           `json:"filename"`
	Namespace string           `json:"namespace"`
	Failures  []*conftestEntry `json:"failures"`
	Warnings  []*conftestEntry `json:"warnings"`
}

type conftestEntry struct {
	Message  string                     `json:"msg"`
	Metadata map[string]json.RawMessage `json:"metadata"`
	Location struct {
		File string `json:"file"`
		Line int    `json:"line"`
	} `json:"loc"`
}

// ParseScannerReport identifies Trivy objects and Conftest result arrays.
func ParseScannerReport(ctx context.Context, data []byte, assetOverride string, set Set) error {
	if bytes.HasPrefix(bytes.TrimSpace(data), []byte("[")) {
		return ParseConftest(ctx, data, assetOverride, set)
	}
	return ParseTrivy(ctx, data, assetOverride, set)
}

func ParseConftest(ctx context.Context, data []byte, assetOverride string, set Set) error {
	var results []*conftestResult
	if err := json.Unmarshal(data, &results); err != nil {
		return fmt.Errorf("decode Conftest report: %w", err)
	}
	if results == nil {
		return errors.New("expected a Conftest result array")
	}
	for i, result := range results {
		if result == nil || strings.TrimSpace(result.Namespace) == "" {
			return fmt.Errorf("Conftest result %d must have a namespace", i)
		}
		filename := strings.TrimPrefix(strings.TrimSpace(result.Filename), "./")
		for _, group := range []struct {
			severity    string
			disposition string
			entries     []*conftestEntry
		}{{"HIGH", "failure", result.Failures}, {"MEDIUM", "warning", result.Warnings}} {
			for _, entry := range group.entries {
				if err := ctx.Err(); err != nil {
					return err
				}
				if entry == nil || strings.TrimSpace(entry.Message) == "" {
					return fmt.Errorf("Conftest result %d has a finding without a message", i)
				}
				message := strings.TrimSpace(entry.Message)
				rule := entry.metadata("rule_id")
				component := entry.metadata("resource")
				if match := conftestRule.FindStringSubmatch(message); match != nil {
					rule = first(rule, match[1])
					prefix, _, found := strings.Cut(strings.TrimSpace(message[len(match[0]):]), ": ")
					if found {
						component = first(component, strings.TrimSpace(prefix))
					}
				}
				rule = first(rule, entry.metadata("query"), strings.TrimSpace(result.Namespace)+"."+group.disposition)

				location := strings.TrimPrefix(strings.TrimSpace(entry.Location.File), "./")
				asset := first(assetOverride, filename, location)
				if asset == "" {
					return fmt.Errorf("Conftest result %d has a finding without a file or asset", i)
				}
				lines := []int{}
				if entry.Location.Line > 0 {
					lines = append(lines, entry.Location.Line)
				}
				severity := strings.ToUpper(entry.metadata("severity"))
				if !slices.Contains(severities, severity) {
					severity = group.severity
				}
				set.Add(Finding{
					Asset: asset, RuleID: rule, Location: first(location, filename, asset),
					Component: component, Kind: "misconfiguration", Severity: severity, Title: message,
					FixedVersions: []string{}, InstalledVersions: []string{}, Lines: lines, Occurrences: 1,
				})
			}
		}
	}
	return ctx.Err()
}

func (entry *conftestEntry) metadata(key string) string {
	var value string
	if raw, exists := entry.Metadata[key]; exists {
		if err := json.Unmarshal(raw, &value); err != nil {
			return ""
		}
	}
	return strings.TrimSpace(value)
}
