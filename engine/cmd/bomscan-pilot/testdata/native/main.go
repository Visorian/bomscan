// The scanner check compares a local directory with its Wasm tar scan.
// It does not construct an image or run a Dockerfile.
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/Visorian/bomscan/engine/internal/bundle"
	"github.com/Visorian/bomscan/engine/internal/catalog"
	"github.com/Visorian/bomscan/engine/internal/rootfs"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: native DIRECTORY VERSION")
		os.Exit(2)
	}
	if err := scan(context.Background(), os.Args[1], os.Args[2]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func scan(ctx context.Context, dir, version string) error {
	digest, err := rootfs.Digest(ctx, dir)
	if err != nil {
		return err
	}
	layer, err := catalog.ScanLayerDir(ctx, dir, false)
	if err != nil {
		return err
	}
	doc, err := bundle.CollectDocument(ctx, dir)
	if err != nil {
		return err
	}
	data, _, err := catalog.Compose([]*catalog.LayerSummary{layer}, catalog.ComposeOptions{
		SourceName: "filesystem@" + digest.String(), SourceType: "file", ToolVersion: version,
		FailOnUnsupported: true, ExtraDocuments: [][]byte{nil, doc},
	})
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(data)
	return err
}
