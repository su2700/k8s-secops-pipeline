package findings

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

type trivyReport struct {
	SchemaVersion *int
	ArtifactName  string
	ArtifactType  string
	Results       json.RawMessage
}

type trivyResult struct {
	Target            string
	Class             string
	Vulnerabilities   []*trivyEntry
	Misconfigurations []*trivyEntry
}

type trivyEntry struct {
	VulnerabilityID, ID, AVDID     string
	Status, Severity, Title        string
	PkgName, PkgPath, FilePath     string
	FixedVersion, InstalledVersion string
	KnownExploited, Exploitable    bool
	CauseMetadata                  struct {
		Resource  string
		StartLine int
	}
}

// ParseTrivy adds the findings from one report to the supplied set.
func ParseTrivy(ctx context.Context, data []byte, assetOverride string, set Set) error {
	var source *trivyReport
	if err := json.Unmarshal(data, &source); err != nil {
		return fmt.Errorf("decode Trivy report: %w", err)
	}
	if source == nil || (source.Results == nil &&
		(source.SchemaVersion == nil || strings.TrimSpace(source.ArtifactName) == "")) {
		return errors.New("expected a Trivy JSON report")
	}
	var results []*trivyResult
	if source.Results != nil {
		if err := json.Unmarshal(source.Results, &results); err != nil {
			return fmt.Errorf("decode Results: %w", err)
		}
	}
	artifact := strings.TrimSpace(source.ArtifactName)
	for i, result := range results {
		if err := ctx.Err(); err != nil {
			return err
		}
		if result == nil {
			return fmt.Errorf("Results[%d] must be an object", i)
		}
		target := strings.TrimPrefix(strings.TrimSpace(result.Target), "./")
		asset := target
		location := target
		if source.ArtifactType == "container_image" {
			asset = imageRepository(artifact)
			if result.Class == "os-pkgs" {
				location = "os-packages"
			}
		}
		asset = first(assetOverride, asset, artifact)

		for _, group := range []struct {
			kind    string
			entries []*trivyEntry
		}{{"vulnerability", result.Vulnerabilities}, {"misconfiguration", result.Misconfigurations}} {
			for j, entry := range group.entries {
				if err := ctx.Err(); err != nil {
					return err
				}
				if entry == nil {
					return fmt.Errorf("Results[%d] %s entry %d must be an object", i, group.kind, j)
				}
				rule := entry.VulnerabilityID
				if group.kind == "misconfiguration" {
					switch strings.ToUpper(strings.TrimSpace(entry.Status)) {
					case "PASS", "PASSED", "EXCEPTION", "SKIP", "SKIPPED", "NOT_APPLICABLE":
						continue
					}
					rule = entry.ID
				}
				rule = first(strings.TrimSpace(rule), strings.TrimSpace(entry.AVDID))
				if asset == "" || rule == "" {
					return fmt.Errorf("Results[%d] %s entry %d is missing its asset or rule ID", i, group.kind, j)
				}

				severity := strings.ToUpper(strings.TrimSpace(entry.Severity))
				if !slices.Contains(severities, severity) {
					severity = "UNKNOWN"
				}
				path := strings.TrimPrefix(strings.TrimSpace(first(entry.PkgPath, entry.FilePath)), "./")
				lines := []int{}
				if entry.CauseMetadata.StartLine > 0 {
					lines = append(lines, entry.CauseMetadata.StartLine)
				}
				set.Add(Finding{
					Asset: asset, RuleID: rule, Location: first(path, location, asset),
					Component: first(strings.TrimSpace(entry.PkgName), strings.TrimSpace(entry.CauseMetadata.Resource)),
					Kind:      group.kind, Severity: severity, Title: strings.TrimSpace(entry.Title),
					FixedVersions: versions(entry.FixedVersion), InstalledVersions: versions(entry.InstalledVersion),
					Lines: lines, ExploitSignal: entry.KnownExploited || entry.Exploitable, Occurrences: 1,
				})
			}
		}
	}
	return ctx.Err()
}

func first(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

func versions(value string) []string {
	values := []string{}
	for _, part := range strings.Split(value, ",") {
		if part = strings.TrimSpace(part); part != "" {
			values = append(values, part)
		}
	}
	slices.Sort(values)
	return slices.Compact(values)
}

func imageRepository(reference string) string {
	if strings.HasPrefix(reference, "sha256:") && !strings.Contains(reference, "/") {
		return reference
	}
	name, _, _ := strings.Cut(reference, "@")
	leafStart := strings.LastIndexByte(name, '/') + 1
	leaf, _, _ := strings.Cut(name[leafStart:], ":")
	return name[:leafStart] + leaf
}

// ParseBaseline accepts either a raw scanner report or a previously emitted state.
func ParseBaseline(ctx context.Context, data []byte, assetOverride string) (Set, error) {
	if bytes.HasPrefix(bytes.TrimSpace(data), []byte("[")) {
		set := make(Set)
		return set, ParseConftest(ctx, data, assetOverride, set)
	}
	var header struct {
		Format json.RawMessage `json:"format"`
	}
	if err := json.Unmarshal(data, &header); err != nil {
		return nil, fmt.Errorf("decode baseline: %w", err)
	}
	set := make(Set)
	if header.Format == nil {
		if err := ParseTrivy(ctx, data, assetOverride, set); err != nil {
			return nil, err
		}
		return set, nil
	}

	var report Report
	if err := json.Unmarshal(data, &report); err != nil {
		return nil, fmt.Errorf("decode baseline state: %w", err)
	}
	if report.Format != Format || report.Findings == nil {
		return nil, errors.New("unsupported baseline state format")
	}
	seen := make(map[string]bool)
	for _, row := range report.Findings {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !slices.Contains(statuses, row.Status) || !slices.Contains(severities, row.Severity) ||
			row.Occurrences < 1 || row.FixedVersions == nil || row.InstalledVersions == nil ||
			row.Lines == nil || seen[row.Fingerprint] || row.Fingerprint != row.Finding.Fingerprint() {
			return nil, errors.New("invalid or duplicate finding in baseline state")
		}
		seen[row.Fingerprint] = true
		if row.Status != "Resolved" {
			set[row.Fingerprint] = row.Finding
		}
	}
	return set, ctx.Err()
}
