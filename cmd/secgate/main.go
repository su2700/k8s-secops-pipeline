package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"

	"github.com/su2700/k8s-secops-pipeline/internal/findings"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		stop()
		os.Exit(2)
	}
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) > 0 && args[0] == "publish-pr" {
		return publishPR(ctx, args[1:], stdout, stderr, githubPublisher())
	}
	flags := flag.NewFlagSet("secgate", flag.ContinueOnError)
	flags.SetOutput(stderr)
	baselinePath := flags.String("baseline", "", "previous scanner report or processed JSON state")
	asset := flags.String("asset", "", "stable asset name for reports covering one asset")
	contextPath := flags.String("context", "", "JSON file with asset flags and known exploit IDs")
	exposed := flags.String("exposed", "", "comma-separated exposed asset names")
	critical := flags.String("critical", "", "comma-separated critical asset names")
	jsonPath := flags.String("out-json", "findings.json", "normalized JSON output path")
	markdownPath := flags.String("out-md", "", "Markdown output path (defaults to stdout)")
	diffPath := flags.String("out-diff", "", "optional grouped comparison JSON path")
	flags.Usage = func() {
		fmt.Fprintln(stderr, "Usage: secgate [options] REPORT.json [REPORT.json ...]")
		fmt.Fprintln(stderr, "       secgate publish-pr --help")
		flags.PrintDefaults()
	}

	// Go flags stop at the first positional argument. Resume after each report.
	var paths, trailing []string
	if end := slices.Index(args, "--"); end >= 0 {
		trailing = args[end+1:]
		args = args[:end]
	}
	for len(args) > 0 {
		if err := flags.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil
			}
			return err
		}
		args = flags.Args()
		if len(args) > 0 {
			paths = append(paths, args[0])
			args = args[1:]
		}
	}
	paths = append(paths, trailing...)
	if len(paths) == 0 || *jsonPath == "" {
		flags.Usage()
		return errors.New("provide at least one current report and a JSON output path")
	}
	if *diffPath != "" && *baselinePath == "" {
		return errors.New("--out-diff requires --baseline")
	}
	if err := checkPaths(append(slices.Clone(paths), *baselinePath, *contextPath),
		[]string{*jsonPath, *markdownPath, *diffPath}); err != nil {
		return err
	}

	current := make(findings.Set)
	for _, path := range paths {
		data, err := read(ctx, path)
		if err != nil {
			return err
		}
		if err := findings.ParseScannerReport(ctx, data, strings.TrimSpace(*asset), current); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
	}
	var baseline findings.Set
	if *baselinePath != "" {
		data, err := read(ctx, *baselinePath)
		if err != nil {
			return err
		}
		baseline, err = findings.ParseBaseline(ctx, data, strings.TrimSpace(*asset))
		if err != nil {
			return fmt.Errorf("%s: %w", *baselinePath, err)
		}
	}
	config := findings.Context{}
	if *contextPath != "" {
		data, err := read(ctx, *contextPath)
		if err != nil {
			return err
		}
		var decoded *findings.Context
		if err := json.Unmarshal(data, &decoded); err != nil {
			return fmt.Errorf("%s: decode context: %w", *contextPath, err)
		}
		if decoded == nil {
			return fmt.Errorf("%s: expected a JSON object", *contextPath)
		}
		config = *decoded
		for _, id := range config.KnownExploited {
			if strings.TrimSpace(id) == "" {
				return fmt.Errorf("%s: known_exploited must contain nonempty rule IDs", *contextPath)
			}
		}
	}
	if config.Assets == nil {
		config.Assets = make(map[string]findings.AssetFlags)
	}
	for i, list := range []string{*exposed, *critical} {
		for _, name := range strings.Split(list, ",") {
			name = strings.TrimSpace(name)
			if name == "" {
				continue
			}
			value := config.Assets[name]
			value.Exposed = value.Exposed || i == 0
			value.Critical = value.Critical || i == 1
			config.Assets[name] = value
		}
	}

	report := findings.BuildReport(current, baseline, config)
	if err := writeOutput(ctx, *jsonPath, func(w io.Writer) error {
		publisher := findings.DryRunPublisher{Writer: w}
		return publisher.Publish(ctx, report)
	}); err != nil {
		return err
	}
	if *diffPath != "" {
		if err := writeOutput(ctx, *diffPath, func(w io.Writer) error {
			return findings.WriteJSON(w, report.Diff())
		}); err != nil {
			return err
		}
	}
	if *markdownPath == "" {
		_, err := io.WriteString(stdout, report.Markdown())
		return err
	}
	return writeOutput(ctx, *markdownPath, func(w io.Writer) error {
		_, err := io.WriteString(w, report.Markdown())
		return err
	})
}

func read(ctx context.Context, path string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return os.ReadFile(path)
}

func checkPaths(inputs, outputs []string) error {
	type identity struct {
		path string
		info os.FileInfo
	}
	var seen []identity
	for i, path := range append(slices.Clone(inputs), outputs...) {
		if path == "" {
			continue
		}
		absolute, err := filepath.Abs(path)
		if err != nil {
			return err
		}
		if resolved, err := filepath.EvalSymlinks(absolute); err == nil {
			absolute = resolved
		} else if dir, err := filepath.EvalSymlinks(filepath.Dir(absolute)); err == nil {
			absolute = filepath.Join(dir, filepath.Base(absolute))
		}
		info, err := os.Stat(path)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if i >= len(inputs) {
			for _, other := range seen {
				if absolute == other.path || (info != nil && other.info != nil && os.SameFile(info, other.info)) {
					return fmt.Errorf("use distinct paths for inputs and outputs: %s", path)
				}
			}
		}
		seen = append(seen, identity{absolute, info})
	}
	return nil
}

func writeOutput(ctx context.Context, path string, write func(io.Writer) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".secgate-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	writeErr := write(file)
	closeErr := file.Close()
	if err := errors.Join(writeErr, closeErr); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}
