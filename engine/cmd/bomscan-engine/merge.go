package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/Visorian/bomscan/engine/internal/sboms"
)

// generator names this engine in the bundles and records it writes.
func generator() sboms.Generator {
	return sboms.Generator{Name: "bomscan-engine", Version: version}
}

func runMerge(ctx context.Context, args []string, stderr io.Writer) error {
	flags := flag.NewFlagSet("merge", flag.ContinueOnError)
	flags.SetOutput(stderr)
	output := flags.String("output", "", "new bundle file")
	if err := flags.Parse(args[1:]); errors.Is(err, flag.ErrHelp) {
		return nil
	} else if err != nil {
		return &usageError{err.Error()}
	}
	if *output == "" {
		return &usageError{"--output is required"}
	}
	if flags.NArg() == 0 {
		return &usageError{"merge requires at least one bundle"}
	}
	if _, err := os.Lstat(*output); err == nil {
		return fmt.Errorf("output already exists: %s", *output)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	var merger sboms.Merger
	for _, path := range flags.Args() {
		if err := ctx.Err(); err != nil {
			return err
		}
		data, err := readBoundedFile(path, sboms.MaxBytes)
		if err != nil {
			return fmt.Errorf("read bundle %s: %w", path, err)
		}
		if err := merger.Add(data); err != nil {
			return fmt.Errorf("merge %s: %w", path, err)
		}
	}
	merged, err := merger.Bundle(generator())
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(*output), 0755); err != nil {
		return err
	}
	staging, err := os.MkdirTemp(filepath.Dir(*output), ".bomscan-merge-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(staging)
	staged := filepath.Join(staging, "bomscan-sboms.json")
	if err := os.WriteFile(staged, merged, 0644); err != nil {
		return err
	}
	return publish(staged, *output)
}
