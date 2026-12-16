package main

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

// verifyProvenance checks that the published image index carries a BuildKit
// SLSA provenance attestation for the selected platform whose source revision
// and base image digests match the fixture.
func verifyProvenance(ctx context.Context, f fixture) (map[string]any, error) {
	reference, err := name.NewDigest(f.Image)
	if err != nil {
		return nil, fmt.Errorf("image must be a digest reference: %w", err)
	}
	platform, err := v1.ParsePlatform(f.Platform)
	if err != nil {
		return nil, err
	}
	options := []remote.Option{remote.WithContext(ctx), remote.WithAuthFromKeychain(authn.DefaultKeychain)}
	index, err := remote.Index(reference, options...)
	if err != nil {
		return nil, err
	}
	manifest, err := index.IndexManifest()
	if err != nil {
		return nil, err
	}
	var selected *v1.Hash
	for _, descriptor := range manifest.Manifests {
		if descriptor.Platform != nil && descriptor.Platform.Satisfies(*platform) {
			selected = &descriptor.Digest
			break
		}
	}
	if selected == nil {
		return nil, fmt.Errorf("no %s manifest", f.Platform)
	}
	for _, descriptor := range manifest.Manifests {
		if descriptor.Annotations["vnd.docker.reference.type"] != "attestation-manifest" ||
			descriptor.Annotations["vnd.docker.reference.digest"] != selected.String() {
			continue
		}
		attestation, err := index.Image(descriptor.Digest)
		if err != nil {
			return nil, err
		}
		layers, err := attestation.Manifest()
		if err != nil {
			return nil, err
		}
		for _, layer := range layers.Layers {
			if layer.Annotations["in-toto.io/predicate-type"] != "https://slsa.dev/provenance/v1" {
				continue
			}
			blob, err := attestation.LayerByDigest(layer.Digest)
			if err != nil {
				return nil, err
			}
			reader, err := blob.Uncompressed()
			if err != nil {
				return nil, err
			}
			var statement struct {
				Predicate struct {
					BuildDefinition struct {
						ExternalParameters struct {
							Request struct {
								Args map[string]string `json:"args"`
								Root struct {
									Request struct {
										Args map[string]string `json:"args"`
									} `json:"request"`
								} `json:"root"`
							} `json:"request"`
						} `json:"externalParameters"`
						ResolvedDependencies []struct {
							URI    string            `json:"uri"`
							Digest map[string]string `json:"digest"`
						} `json:"resolvedDependencies"`
					} `json:"buildDefinition"`
				} `json:"predicate"`
			}
			err = json.NewDecoder(reader).Decode(&statement)
			if closeErr := reader.Close(); err == nil {
				err = closeErr
			}
			if err != nil {
				return nil, fmt.Errorf("decode provenance: %w", err)
			}
			definition := statement.Predicate.BuildDefinition
			// BuildKit records build arguments on the request and VCS arguments on
			// its root request.
			request := definition.ExternalParameters.Request
			args := make(map[string]string)
			maps.Copy(args, request.Args)
			maps.Copy(args, request.Root.Request.Args)
			if args["vcs:revision"] != f.Revision {
				return nil, fmt.Errorf("provenance revision %q, expected %s", args["vcs:revision"], f.Revision)
			}
			materials := make([]string, 0, len(definition.ResolvedDependencies))
			dependencies := make([]string, 0, len(definition.ResolvedDependencies))
			for _, dependency := range definition.ResolvedDependencies {
				materials = append(materials, "sha256:"+dependency.Digest["sha256"])
				dependencies = append(dependencies, dependency.URI+"@sha256:"+dependency.Digest["sha256"])
			}
			slices.Sort(materials)
			expected := slices.Sorted(slices.Values(f.ProvenanceMaterials))
			if !slices.Equal(materials, expected) {
				return nil, fmt.Errorf("provenance materials %v, expected %v", materials, expected)
			}
			buildArgs := make(map[string]string)
			for key, value := range args {
				if key, ok := strings.CutPrefix(key, "build-arg:"); ok {
					buildArgs[key] = value
				}
			}
			return map[string]any{
				"platformManifest":     selected.String(),
				"attestationManifest":  descriptor.Digest.String(),
				"source":               args["vcs:source"],
				"revision":             args["vcs:revision"],
				"buildArgs":            buildArgs,
				"resolvedDependencies": dependencies,
			}, nil
		}
	}
	return nil, fmt.Errorf("no SLSA provenance attestation for %s", selected)
}
