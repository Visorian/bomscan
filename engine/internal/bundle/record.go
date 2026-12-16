//go:build linux

package bundle

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"runtime"
	"strings"

	"github.com/Visorian/bomscan/engine/internal/kernel"
	"github.com/Visorian/bomscan/engine/internal/rootfs"
	"golang.org/x/sync/errgroup"
)

const evidencePath = "usr/share/sbom/bomscan-bundled.cdx.json"

type workKind uint8

const (
	workPackageJSON workKind = iota + 1
	workJS
	workSourceMap
)

type workItem struct {
	kind workKind
	name string
}

// CollectDocument scans directory and returns the encoded CycloneDX JSON document
// for any bundled JavaScript packages not already represented by package.json,
// or nil when none are found. Does not write into directory.
func CollectDocument(ctx context.Context, directory string) ([]byte, error) {
	root, err := rootfs.Open(directory)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	reserved, err := root.Resolve(evidencePath, false)
	if err != nil {
		return nil, err
	}
	if _, err := root.Root.Lstat(reserved); !errors.Is(err, fs.ErrNotExist) {
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("reserved bundled evidence already exists: /%s", evidencePath)
	}
	return collectFromFS(ctx, root)
}

// Record supplements package manifests with retained Bun module boundaries and
// source-map content or source indexes mapped into a shipped generated file.
// A source list without content or mappings is not evidence of retained code.
func Record(ctx context.Context, directory string) error {
	root, err := rootfs.Open(directory)
	if err != nil {
		return err
	}
	defer root.Close()
	reserved, err := root.Resolve(evidencePath, false)
	if err != nil {
		return err
	}
	if _, err := root.Root.Lstat(reserved); !errors.Is(err, fs.ErrNotExist) {
		if err != nil {
			return err
		}
		return fmt.Errorf("reserved bundled evidence already exists: /%s", evidencePath)
	}
	data, err := collectFromFS(ctx, root)
	if err != nil {
		return err
	}
	if len(data) == 0 {
		return ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := root.MkdirAllExact(path.Dir(evidencePath), 0o755); err != nil {
		return err
	}
	kernel.ForkLock.RLock()
	defer kernel.ForkLock.RUnlock()
	file, err := root.Root.OpenFile(reserved, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	chmodErr := file.Chmod(0o644)
	_, writeErr := file.Write(data)
	return errors.Join(chmodErr, writeErr, file.Close())
}

func collectFromFS(ctx context.Context, root *rootfs.FS) ([]byte, error) {
	var items []workItem
	err := fs.WalkDir(root.Root.FS(), ".", func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		switch {
		case path.Base(name) == "package.json" && strings.Contains("/"+name, "/node_modules/"):
			items = append(items, workItem{kind: workPackageJSON, name: name})
		case javascript(name):
			items = append(items, workItem{kind: workJS, name: name})
		case strings.HasSuffix(name, ".map") && javascript(strings.TrimSuffix(name, ".map")):
			items = append(items, workItem{kind: workSourceMap, name: name})
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("inspect bundled JavaScript: %w", err)
	}
	if len(items) == 0 {
		return nil, ctx.Err()
	}

	packages := make(map[identity]map[evidence]struct{})
	represented := make(map[identity]bool)

	processOne := func(r *recorder, item workItem) error {
		switch item.kind {
		case workPackageJSON:
			file, err := r.root.Open(item.name)
			if err != nil {
				return err
			}
			defer file.Close()
			var pkg struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			}
			if json.NewDecoder(io.LimitReader(&contextReader{ctx: r.ctx, reader: file}, 1<<20)).Decode(&pkg) == nil && validIdentity(pkg.Name, pkg.Version) {
				r.represented[identity{name: pkg.Name, version: pkg.Version}] = true
			}
			return r.ctx.Err()
		case workJS:
			file, err := r.root.Open(item.name)
			if err != nil {
				return err
			}
			defer file.Close()
			return scanJavaScriptFile(r.ctx, file, r.scanBuf, func(source string, line int) {
				if pkg, ok := locator(source); ok {
					r.add(pkg, evidence{Path: "/" + item.name, Kind: "bun-module-boundary", Source: source, Line: line})
				}
			})
		case workSourceMap:
			return r.sourceMap(item.name)
		}
		return nil
	}

	if len(items) <= 8 || runtime.NumCPU() <= 1 {
		r := &recorder{
			ctx: ctx, root: root.Root,
			packages: packages, represented: represented,
			scanBuf:   make([]byte, 64<<10),
			mapReader: bufio.NewReaderSize(nil, 64<<10),
			mapDecode: make([]byte, 4096),
		}
		for _, item := range items {
			if err := processOne(r, item); err != nil {
				return nil, fmt.Errorf("inspect bundled JavaScript: %w", err)
			}
		}
	} else {
		workers := min(max(runtime.NumCPU(), 2), 8)
		if workers > len(items) {
			workers = len(items)
		}
		locals := make([]*recorder, workers)
		g, gctx := errgroup.WithContext(ctx)
		ch := make(chan workItem, workers*4)
		for w := range workers {
			local := &recorder{
				ctx: gctx, root: root.Root,
				packages:    make(map[identity]map[evidence]struct{}),
				represented: make(map[identity]bool),
				scanBuf:     make([]byte, 64<<10),
				mapReader:   bufio.NewReaderSize(nil, 64<<10),
				mapDecode:   make([]byte, 4096),
			}
			locals[w] = local
			g.Go(func() error {
				for item := range ch {
					if err := processOne(local, item); err != nil {
						return err
					}
				}
				return nil
			})
		}
		g.Go(func() error {
			defer close(ch)
			for _, item := range items {
				select {
				case ch <- item:
				case <-gctx.Done():
					return gctx.Err()
				}
			}
			return nil
		})
		if err := g.Wait(); err != nil {
			return nil, fmt.Errorf("inspect bundled JavaScript: %w", err)
		}
		for _, local := range locals {
			for id := range local.represented {
				represented[id] = true
			}
			for id, evs := range local.packages {
				if packages[id] == nil {
					packages[id] = make(map[evidence]struct{}, len(evs))
				}
				for ev := range evs {
					packages[id][ev] = struct{}{}
				}
			}
		}
	}

	return encodeDocument(ctx, packages, represented)
}
