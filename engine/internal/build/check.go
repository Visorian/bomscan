package build

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Visorian/bomscan/engine/internal/errcode"
	"github.com/Visorian/bomscan/engine/internal/kernel"
)

// CheckWorker runs one command in the current worker with the ID map, overlay,
// mounts and network of a RUN. The overlay is on cache, since the filesystem
// there decides whether the kernel accepts it. The command is the engine
// itself, so the check needs no image.
func CheckWorker(ctx context.Context, cache string, idMap kernel.IDMap, network kernel.Network) (err error) {
	work := filepath.Join(cache, "work")
	if err := os.MkdirAll(work, 0700); err != nil {
		return err
	}
	workspace, err := os.MkdirTemp(work, "check-")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(workspace)) }()
	lower, upper := filepath.Join(workspace, "lower"), filepath.Join(workspace, "upper")
	for _, directory := range []string{lower, upper} {
		if err := os.Mkdir(directory, 0755); err != nil {
			return err
		}
	}
	root, err := mountLayers(workspace, []string{lower}, upper)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, unmount(root)) }()
	if idMap != kernel.MapSingle {
		if err := os.Chown(root, 1, 1); err != nil {
			return fmt.Errorf("--id-map %s maps no UID and GID besides root: %w", idMap, err)
		}
	}
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	const command = "/bomscan-engine"
	var output bytes.Buffer
	err = kernel.Run(ctx, kernel.RunSpec{
		Root:       root,
		WorkingDir: "/",
		Args:       []string{command, "version"},
		Mounts:     []kernel.Mount{{Source: executable, Target: command, ReadOnly: true}},
		SingleID:   idMap == kernel.MapSingle,
		Network:    network,
	}, &output)
	var failed *errcode.Error
	if errors.As(err, &failed) {
		// The probe is not a RUN of the caller's, so drop that code.
		return fmt.Errorf("run a command in the build filesystem: %w: %s", failed.Err, bytes.TrimSpace(output.Bytes()))
	}
	return err
}
