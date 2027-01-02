package rootfs

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"syscall"

	"golang.org/x/sync/errgroup"
)

var errDifferent = errors.New("files differ")

// SameSources reports whether COPY would take the same files from two image roots.
// Like the digest of an image, it ignores timestamps.
func SameSources(ctx context.Context, first, second string, sources Sources) (bool, error) {
	var roots [2]*FS
	var selected [2][]selection
	for i, directory := range []string{first, second} {
		root, err := Open(directory)
		if err != nil {
			return false, err
		}
		defer root.Close()
		if selected[i], err = selectSources(ctx, root, sources, nil, true); err != nil {
			return false, err
		}
		roots[i] = root
	}
	if len(selected[0]) != len(selected[1]) {
		return false, nil
	}
	var regular []string
	xattrBuf := make([]byte, 4096)
	var links [2]map[fileIdentity]string
	for i := range links {
		links[i] = make(map[fileIdentity]string)
	}
	for i, a := range selected[0] {
		b := selected[1][i]
		if a.name != b.name || a.root != b.root || a.info.Mode() != b.info.Mode() || len(a.entries) != len(b.entries) {
			return false, nil
		}
		for j, x := range a.entries {
			y := b.entries[j]
			if x.name != y.name || x.parent != y.parent {
				return false, nil
			}
			same, err := sameMetadata(roots, x.name, [2]fs.FileInfo{x.info, y.info}, &xattrBuf)
			if err != nil || !same {
				return false, err
			}
			if x.info.Mode().IsRegular() {
				firstA, linkedA := firstLink(links[0], x.info, x.name)
				firstB, linkedB := firstLink(links[1], y.info, y.name)
				if firstA != firstB || linkedA != linkedB {
					return false, nil
				}
				regular = append(regular, x.name)
			}
		}
	}
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(min(runtime.NumCPU(), 8))
	for _, name := range regular {
		if gctx.Err() != nil {
			break
		}
		g.Go(func() error { return compareContent(gctx, roots, name) })
	}
	err := g.Wait()
	if errors.Is(err, errDifferent) {
		return false, nil
	}
	return err == nil, errors.Join(err, ctx.Err())
}

func sameMetadata(roots [2]*FS, name string, info [2]fs.FileInfo, xattrBuf *[]byte) (bool, error) {
	uid, gid := ownership(info[0])
	otherUID, otherGID := ownership(info[1])
	mode := info[0].Mode()
	if mode != info[1].Mode() || uid != otherUID || gid != otherGID || mode.IsRegular() && info[0].Size() != info[1].Size() {
		return false, nil
	}
	var attributes [2]map[string]string
	var targets [2]string
	for i, root := range roots {
		var err error
		if attributes[i], _, err = xattrs(filepath.Join(root.dir, name), xattrBuf); err != nil {
			return false, err
		}
		if mode&os.ModeSymlink != 0 {
			if targets[i], err = root.Root.Readlink(name); err != nil {
				return false, err
			}
		}
	}
	return targets[0] == targets[1] && maps.Equal(attributes[0], attributes[1]), nil
}

func compareContent(ctx context.Context, roots [2]*FS, name string) error {
	var files [2]*os.File
	for i, root := range roots {
		file, err := root.Root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			return err
		}
		defer file.Close()
		files[i] = file
	}
	a, b := make([]byte, 128*1024), make([]byte, 128*1024)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, err := io.ReadFull(files[0], a)
		m, otherErr := io.ReadFull(files[1], b)
		if !bytes.Equal(a[:n], b[:m]) {
			return errDifferent
		}
		ended := errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
		if ended && err == otherErr {
			return nil
		}
		if err := errors.Join(err, otherErr); err != nil {
			return err
		}
	}
}
