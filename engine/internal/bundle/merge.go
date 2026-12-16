//go:build linux

package bundle

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"strings"

	"github.com/Visorian/bomscan/engine/internal/rootfs"
)

// Merge retains bundled-file evidence that Syft drops when importing CycloneDX.
// It enriches exact-PURL matches without replacing Syft's package identities.
func Merge(ctx context.Context, root, sbom string) error {
	filesystem, err := rootfs.Open(root)
	if err != nil {
		return err
	}
	defer filesystem.Close()
	resolved, err := filesystem.Resolve(evidencePath, true)
	if err != nil {
		return err
	}
	data, err := filesystem.Root.ReadFile(resolved)
	if errors.Is(err, fs.ErrNotExist) {
		return ctx.Err()
	}
	if err != nil {
		return err
	}
	return mergeDocument(ctx, data, sbom, false)
}

// MergeImage adds evidence extracted directly from image layers. Unlike a
// filesystem build, Syft has not seen this supplemental document.
func MergeImage(ctx context.Context, data []byte, sbom string) error {
	if len(data) == 0 {
		return ctx.Err()
	}
	return mergeDocument(ctx, data, sbom, true)
}

func mergeDocument(ctx context.Context, data []byte, sbom string, addMissing bool) error {
	var supplement struct {
		Components []component `json:"components"`
	}
	if err := json.Unmarshal(data, &supplement); err != nil {
		return err
	}
	byPURL := make(map[string]component)
	for _, c := range supplement.Components {
		byPURL[c.PURL] = c
	}
	data, err := os.ReadFile(sbom)
	if err != nil {
		return err
	}
	var document map[string]json.RawMessage
	if err := json.Unmarshal(data, &document); err != nil {
		return err
	}
	var components []map[string]json.RawMessage
	if raw := document["components"]; raw != nil {
		if err := json.Unmarshal(raw, &components); err != nil {
			return err
		}
	}
	matched := make(map[string]bool)
	for _, entry := range components {
		if err := ctx.Err(); err != nil {
			return err
		}
		var purl string
		if raw := entry["purl"]; raw != nil {
			if err := json.Unmarshal(raw, &purl); err != nil {
				return err
			}
		}
		supplied, ok := byPURL[purl]
		if !ok {
			continue
		}
		matched[purl] = true
		properties := []property{}
		if raw := entry["properties"]; raw != nil {
			if err := json.Unmarshal(raw, &properties); err != nil {
				return err
			}
		}
		seen := make(map[property]bool)
		paths := make(map[string]bool)
		next := 0
		for _, p := range properties {
			seen[p] = true
			if strings.HasPrefix(p.Name, "syft:location:") && strings.HasSuffix(p.Name, ":path") {
				paths[p.Value] = true
				index := strings.TrimSuffix(strings.TrimPrefix(p.Name, "syft:location:"), ":path")
				if n, err := strconv.Atoi(index); err == nil && n >= next {
					next = n + 1
				}
			}
		}
		for _, p := range supplied.Properties {
			if !strings.HasPrefix(p.Name, "syft:location:") && !seen[p] {
				properties = append(properties, p)
				seen[p] = true
			}
		}
		for _, location := range supplied.Evidence.Occurrences {
			if !paths[location.Location] {
				properties = append(properties, property{Name: fmt.Sprintf("syft:location:%d:path", next), Value: location.Location})
				next++
				paths[location.Location] = true
			}
		}
		encoded, err := json.Marshal(properties)
		if err != nil {
			return err
		}
		entry["properties"] = encoded
	}
	for _, c := range supplement.Components {
		if matched[c.PURL] {
			continue
		}
		if !addMissing {
			return fmt.Errorf("Syft omitted bundled package %s", c.PURL)
		}
		raw, err := json.Marshal(c)
		if err != nil {
			return err
		}
		var entry map[string]json.RawMessage
		if err := json.Unmarshal(raw, &entry); err != nil {
			return err
		}
		components = append(components, entry)
	}
	encoded, err := json.Marshal(components)
	if err != nil {
		return err
	}
	document["components"] = encoded
	encoded, err = json.MarshalIndent(document, "", "  ")
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return os.WriteFile(sbom, append(encoded, '\n'), 0644)
}
