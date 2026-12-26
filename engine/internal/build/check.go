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
	"golang.org/x/sys/unix"
)

// checkLayers fails before a build downloads or runs anything if the kernel has no
// mount API for overlays. Copied layers get the full check. Other overlay failures
// depend on the mount, which reports them.
func checkLayers(ctx context.Context, options Options) error {
	if options.Layers == kernel.LayersCopy {
		return CheckWorker(ctx, options.Cache, options.IDMap, options.RunNetwork, options.Layers, options.Bounded)
	}
	fd, err := openOverlay()
	if errors.Is(err, unix.ENOSYS) {
		return err
	}
	if err == nil {
		return unix.Close(fd)
	}
	return nil
}

// CheckWorker runs one command in the current worker with the ID map, layers,
// mounts and network of a RUN. The layers are on cache, since the filesystem
// there decides whether the kernel accepts them. The command is the engine
// itself, so the check needs no image.
func CheckWorker(ctx context.Context, cache string, idMap kernel.IDMap, network kernel.Network, layers kernel.Layers, bounded bool) (err error) {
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
	root, err := mountLayers(ctx, layers, workspace, []string{lower}, upper)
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
		Layers:     layers,
		Bounded:    bounded,
	}, &output)
	var failed *errcode.Error
	if errors.As(err, &failed) {
		// The probe is not a RUN of the caller's, so drop that code.
		return fmt.Errorf("run a command in the build filesystem: %w: %s", failed.Err, bytes.TrimSpace(output.Bytes()))
	}
	return err
}
