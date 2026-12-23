package rootfs

import (
	"archive/tar"
	"bufio"
	"bytes"
	"cmp"
	"compress/bzip2"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"golang.org/x/sys/unix"
)

func Unpack(ctx context.Context, directory string, image v1.Image) error {
	return unpack(ctx, directory, image, nil)
}

// UnpackAsRoot gives every file to root, for a namespace that maps no other ID.
// It returns the number of layer entries that had another user or group.
func UnpackAsRoot(ctx context.Context, directory string, image v1.Image) (int64, error) {
	var remapped atomic.Int64
	err := unpack(ctx, directory, image, &remapped)
	return remapped.Load(), err
}

func unpack(ctx context.Context, directory string, image v1.Image, remapped *atomic.Int64) error {
	if err := os.MkdirAll(directory, 0o755); err != nil {
		return fmt.Errorf("create image root: %w", err)
	}
	f, err := Open(directory)
	if err != nil {
		return err
	}
	defer f.Close()
	f.remapped = remapped
	layers, err := image.Layers()
	if err != nil {
		return fmt.Errorf("read image layers: %w", err)
	}
	empty, err := isEmptyRoot(f)
	if err != nil {
		return fmt.Errorf("inspect image root: %w", err)
	}
	return unpackLayers(ctx, f, layers, empty)
}

// Decompressing a layer does not depend on the layers below it. Stage them all
// at once, while they download, and merge each into the root in image order.
func unpackLayers(ctx context.Context, f *FS, layers []v1.Layer, empty bool) error {
	ctx, cancel := context.WithCancelCause(ctx)
	staged := make([]chan *stagedLayer, len(layers))
	for i := range staged {
		staged[i] = make(chan *stagedLayer, 1)
	}
	var next atomic.Int64
	var workers sync.WaitGroup
	for range min(8, len(layers)) {
		workers.Go(func() {
			copyBuf := make([]byte, 256*1024)
			for i := int(next.Add(1)) - 1; i < len(layers); i = int(next.Add(1)) - 1 {
				open := func() (io.ReadCloser, error) { return OpenLayerTar(layers[i]) }
				var layer *stagedLayer
				err := ctx.Err()
				if err == nil {
					if i == 0 && empty {
						err = applyLayerDirect(ctx, f, open, CopyOptions{UID: -1, GID: -1}, copyBuf)
					} else {
						layer, err = stageLayer(ctx, f, open, copyBuf)
					}
				}
				if err != nil {
					cancel(fmt.Errorf("unpack layer %d: %w", i, err))
				}
				staged[i] <- layer
			}
		})
	}
	defer func() {
		cancel(nil)
		workers.Wait()
		for _, pending := range staged {
			close(pending)
			if layer := <-pending; layer != nil {
				layer.close()
			}
		}
	}()
	copyBuf := make([]byte, 256*1024)
	for i := range layers {
		layer := <-staged[i]
		var err error
		if layer != nil {
			if ctx.Err() == nil {
				err = layer.merge(ctx, f, copyBuf)
			}
			layer.close()
		}
		// Another layer's failure cancels this one, so report that first.
		if cause := context.Cause(ctx); cause != nil {
			return cause
		}
		if err != nil {
			return fmt.Errorf("unpack layer %d: %w", i, err)
		}
	}
	return nil
}

func (f *FS) remapOwner(h *tar.Header) {
	// A hard link has the owner of its target, which is an entry of its own.
	if f.remapped == nil || h.Typeflag == tar.TypeLink || h.Uid == 0 && h.Gid == 0 {
		return
	}
	h.Uid, h.Gid = 0, 0
	f.remapped.Add(1)
}

func isEmptyRoot(f *FS) (bool, error) {
	dir, err := f.Root.Open(".")
	if err != nil {
		return false, err
	}
	defer dir.Close()
	_, err = dir.ReadDir(1)
	if errors.Is(err, io.EOF) {
		return true, nil
	}
	return false, err
}

func validateWhiteoutName(name, base string) (target string, opaque bool, err error) {
	if base == ".wh..wh..opq" {
		return "", true, nil
	}
	target = strings.TrimPrefix(base, ".wh.")
	if target == "" || target == "." || target == ".." {
		return "", false, fmt.Errorf("invalid whiteout %q", name)
	}
	return target, false, nil
}

type whiteoutOp struct {
	parent string
	target string
	opaque bool
}

type stagedOp struct {
	name      string
	stageName string
	header    *tar.Header
}

func applyLayerDirect(ctx context.Context, f *FS, open func() (io.ReadCloser, error), opts CopyOptions, copyBuf []byte) error {
	rc := newResolveCache(f)
	var directories []*tar.Header
	var links []*tar.Header
	if err := walkTar(ctx, open, func(h *tar.Header, r io.Reader) error {
		if opts.Unpack {
			adaptArchiveEntry(h)
		}
		name, err := archivePath(h.Name)
		if err != nil {
			return err
		}
		if name == "." {
			return nil
		}
		base := path.Base(name)
		if strings.HasPrefix(base, ".wh.") && !opts.Unpack {
			// On an empty root there are no lower-layer entries to resolve parents against;
			// validate whiteout syntax without resolving against already-extracted same-layer entries.
			if _, _, err := validateWhiteoutName(name, base); err != nil {
				return err
			}
			return nil
		}
		if opts.UID >= 0 {
			h.Uid = opts.UID
		}
		if opts.GID >= 0 {
			h.Gid = opts.GID
		}
		f.remapOwner(h)
		if h.Typeflag == tar.TypeLink {
			cp := *h
			links = append(links, &cp)
			return nil
		}
		if err := writeTarEntry(f, rc, name, h, r, copyBuf); err != nil {
			return fmt.Errorf("write %q: %w", name, err)
		}
		if h.Typeflag == tar.TypeDir {
			cp := *h
			directories = append(directories, &cp)
		}
		return nil
	}); err != nil {
		return err
	}
	if err := applyHardlinks(f, rc, links); err != nil {
		return err
	}
	return restoreDirectories(f, rc, directories)
}

// adaptArchiveEntry accepts what an image layer must not contain but archives do.
// Like BuildKit, it keeps every name below the destination and leaves out the
// attributes a user namespace cannot set, such as SELinux labels.
func adaptArchiveEntry(h *tar.Header) {
	h.Name = strings.TrimPrefix(path.Clean("/"+h.Name), "/")
	if h.Typeflag == tar.TypeLink {
		h.Linkname = strings.TrimPrefix(path.Clean("/"+h.Linkname), "/")
	}
	maps.DeleteFunc(h.Xattrs, func(name, _ string) bool {
		return strings.HasPrefix(name, "trusted.") || strings.HasPrefix(name, "security.") && name != "security.capability"
	})
}

var errXZ = errors.New("ADD cannot read xz files, use COPY to keep them packed")

// unpackArchive extracts an ADD source and reports whether it was a tar archive.
func unpackArchive(ctx context.Context, source, dest *FS, archive entry, destination string, opts CopyOptions) (bool, error) {
	probe, err := openArchive(source, archive.name, nil)
	if errors.Is(err, errXZ) {
		return false, err
	}
	if err != nil {
		return false, nil // Not compressed data after all, so a file to copy.
	}
	_, tarErr := tar.NewReader(probe).Next()
	if err := probe.Close(); err != nil {
		return false, err
	}
	if tarErr != nil {
		return false, nil
	}
	resolved, err := dest.Resolve(destination, true)
	if err != nil {
		return false, err
	}
	if _, err := dest.Root.Stat(resolved); errors.Is(err, fs.ErrNotExist) {
		if err := dest.MkdirAllExact(resolved, 0o755); err != nil {
			return false, err
		}
		if err := dest.Root.Chown(resolved, opts.UID, opts.GID); err != nil {
			return false, err
		}
	} else if err != nil {
		return false, err
	}
	root, err := dest.Root.OpenRoot(resolved)
	if err != nil {
		return false, err
	}
	defer root.Close()
	if !opts.Chown {
		opts.UID, opts.GID = -1, -1
	}
	open := func() (io.ReadCloser, error) { return openArchive(source, archive.name, archive.check) }
	return true, applyLayerDirect(ctx, &FS{Root: root, remapped: opts.Remapped}, open, opts, make([]byte, 256*1024))
}

// checkedFile fails on Close if the content is not what the build planned to read.
type checkedFile struct {
	file   *os.File
	name   string
	digest string
	hash   hash.Hash
}

func (f *checkedFile) Read(p []byte) (int, error) {
	n, err := f.file.Read(p)
	f.hash.Write(p[:n])
	return n, err
}

func (f *checkedFile) Close() error {
	_, err := io.Copy(io.Discard, f) // What follows the archive counts too.
	if err == nil && hex.EncodeToString(f.hash.Sum(nil)) != f.digest {
		err = changedInput(f.name)
	}
	return errors.Join(err, f.file.Close())
}

func openArchive(source *FS, name string, check *inputStamp) (io.ReadCloser, error) {
	file, err := source.Root.Open(name)
	if err != nil {
		return nil, err
	}
	var in io.ReadCloser = file
	if check != nil {
		in = &checkedFile{file, name, check.digest, sha256.New()}
	}
	br := bufio.NewReaderSize(in, 256*1024)
	if tar, err := decompress(br, in); tar != nil || err != nil {
		return tar, err
	}
	magic, _ := br.Peek(6)
	switch {
	case bytes.HasPrefix(magic, []byte("BZh")):
		return &compositeReadCloser{Reader: bzip2.NewReader(br), closers: []io.Closer{in}}, nil
	case bytes.Equal(magic, []byte("\xfd7zXZ\x00")):
		return nil, errors.Join(errXZ, in.Close())
	}
	return &compositeReadCloser{Reader: br, closers: []io.Closer{in}}, nil
}

// stagedLayer holds a decompressed layer until the layers below it are merged.
type stagedLayer struct {
	dir       *os.File
	whiteouts []whiteoutOp
	ops       []stagedOp
	links     []*tar.Header
}

func (l *stagedLayer) close() {
	_ = l.dir.Close()
	_ = os.RemoveAll(l.dir.Name())
}

// stageLayer unpacks a layer in a single decompression pass: regular file
// payloads are streamed directly to a flat sibling staging directory with
// metadata applied on the open fd, and all other entries are collected.
func stageLayer(ctx context.Context, f *FS, open func() (io.ReadCloser, error), copyBuf []byte) (*stagedLayer, error) {
	stageParent := filepath.Dir(f.dir)
	if stageParent == "" || !sameDevicePath(f.dir, stageParent) {
		stageParent = ""
	}
	stageDir, err := os.MkdirTemp(stageParent, ".bomscan-stage-*")
	if err != nil {
		stageDir, err = os.MkdirTemp("", ".bomscan-stage-*")
		if err != nil {
			return nil, fmt.Errorf("create unpack stage dir: %w", err)
		}
	}
	dir, err := os.Open(stageDir)
	if err != nil {
		_ = os.RemoveAll(stageDir)
		return nil, err
	}
	layer := &stagedLayer{dir: dir}

	nextID := 0
	currentBucket := -1
	err = walkTar(ctx, open, func(h *tar.Header, r io.Reader) error {
		name, err := archivePath(h.Name)
		if err != nil {
			return err
		}
		if name == "." {
			return nil
		}
		base := path.Base(name)
		if strings.HasPrefix(base, ".wh.") {
			target, opaque, err := validateWhiteoutName(name, base)
			if err != nil {
				return err
			}
			layer.whiteouts = append(layer.whiteouts, whiteoutOp{
				parent: path.Dir(name),
				target: target,
				opaque: opaque,
			})
			return nil
		}
		f.remapOwner(h)
		switch h.Typeflag {
		case tar.TypeLink:
			cp := *h
			layer.links = append(layer.links, &cp)
		case tar.TypeDir, tar.TypeSymlink:
			cp := *h
			layer.ops = append(layer.ops, stagedOp{name: name, header: &cp})
		case tar.TypeReg, tar.TypeRegA:
			bucket := nextID / 1024
			if bucket != currentBucket {
				if err := os.Mkdir(filepath.Join(stageDir, fmt.Sprintf("b%d", bucket)), 0o700); err != nil {
					return err
				}
				currentBucket = bucket
			}
			stageName := fmt.Sprintf("b%d/%d", bucket, nextID)
			nextID++
			out, err := os.OpenFile(filepath.Join(stageDir, stageName), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
			if err != nil {
				return fmt.Errorf("stage %q: %w", name, err)
			}
			_, copyErr := io.CopyBuffer(writerOnly{out}, r, copyBuf)
			var metaErr error
			if copyErr == nil {
				metaErr = applyFDMetadata(out, h.Uid, h.Gid, h.FileInfo().Mode(), h.ModTime, h.Xattrs)
			}
			closeErr := out.Close()
			if err := errors.Join(copyErr, metaErr, closeErr); err != nil {
				return fmt.Errorf("write %q: %w", name, err)
			}
			cp := *h
			layer.ops = append(layer.ops, stagedOp{name: name, stageName: stageName, header: &cp})
		default:
			return fmt.Errorf("write %q: unsupported archive entry type %d", name, h.Typeflag)
		}
		return nil
	})
	if err != nil {
		layer.close()
		return nil, err
	}
	return layer, nil
}

// merge applies whiteouts against the lower root first. Staged entries then
// move into the root via O(1) renameat in original tar order.
func (l *stagedLayer) merge(ctx context.Context, f *FS, copyBuf []byte) error {
	stageDir := l.dir.Name()
	stageFD := int(l.dir.Fd())

	// Phase A: apply all whiteouts against the lower root before materializing any
	// entry from this layer (matching OCI late-whiteout semantics).
	for _, w := range l.whiteouts {
		if err := ctx.Err(); err != nil {
			return err
		}
		parent, err := f.Resolve(w.parent, true)
		if err != nil {
			return err
		}
		if w.opaque {
			dir, err := f.Root.Open(parent)
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				return err
			}
			entries, readErr := dir.ReadDir(-1)
			closeErr := dir.Close()
			if err := errors.Join(readErr, closeErr); err != nil {
				return err
			}
			for _, entry := range entries {
				if err := f.Root.RemoveAll(path.Join(parent, entry.Name())); err != nil {
					return err
				}
			}
			continue
		}
		if err := f.Root.RemoveAll(path.Join(parent, w.target)); err != nil {
			return err
		}
	}

	// Phase B: materialize staged entries in exact tar order into f.
	rc := newResolveCache(f)
	var directories []*tar.Header
	var cachedParentPath string
	var cachedParent *os.File
	closeCachedParent := func() {
		if cachedParent != nil {
			_ = cachedParent.Close()
			cachedParent = nil
			cachedParentPath = ""
		}
	}
	defer closeCachedParent()

	openParent := func(resolvedParent string) (*os.File, error) {
		if cachedParent != nil && cachedParentPath == resolvedParent {
			return cachedParent, nil
		}
		closeCachedParent()
		p, err := f.Root.Open(resolvedParent)
		if err != nil {
			return nil, err
		}
		cachedParent = p
		cachedParentPath = resolvedParent
		return p, nil
	}

	for _, op := range l.ops {
		if err := ctx.Err(); err != nil {
			return err
		}
		h := op.header
		resolvedParent, err := rc.mkdirAll(path.Dir(op.name), 0o755)
		if err != nil {
			return fmt.Errorf("write %q: %w", op.name, err)
		}
		base := path.Base(op.name)
		resolved := base
		if resolvedParent != "." {
			resolved = resolvedParent + "/" + base
		}
		switch h.Typeflag {
		case tar.TypeDir:
			removed, err := removeExistingTracked(f, resolved, true)
			if err != nil {
				return fmt.Errorf("write %q: %w", op.name, err)
			}
			if removed {
				closeCachedParent()
				rc.invalidatePrefix(op.name)
				rc.invalidatePrefix(resolved)
			}
			if err := f.Root.MkdirAll(resolved, 0o755); err != nil {
				return fmt.Errorf("write %q: %w", op.name, err)
			}
			directories = append(directories, h)
		case tar.TypeSymlink:
			removed, err := removeExistingTracked(f, resolved, false)
			if err != nil {
				return fmt.Errorf("write %q: %w", op.name, err)
			}
			if removed {
				closeCachedParent()
			}
			rc.invalidatePrefix(op.name)
			rc.invalidatePrefix(resolved)
			if err := f.Root.Symlink(h.Linkname, resolved); err != nil {
				return fmt.Errorf("write %q: %w", op.name, err)
			}
			if err := f.Root.Lchown(resolved, h.Uid, h.Gid); err != nil {
				return fmt.Errorf("write %q: %w", op.name, err)
			}
		case tar.TypeReg, tar.TypeRegA:
			parentFile, err := openParent(resolvedParent)
			if err != nil {
				return fmt.Errorf("write %q: %w", op.name, err)
			}
			err = unix.Renameat(stageFD, op.stageName, int(parentFile.Fd()), base)
			if errors.Is(err, unix.EISDIR) || errors.Is(err, unix.ENOTEMPTY) || errors.Is(err, unix.EEXIST) {
				closeCachedParent()
				if rmErr := f.Root.RemoveAll(resolved); rmErr != nil {
					return fmt.Errorf("write %q: %w", op.name, rmErr)
				}
				rc.invalidatePrefix(op.name)
				rc.invalidatePrefix(resolved)
				parentFile, err = openParent(resolvedParent)
				if err != nil {
					return fmt.Errorf("write %q: %w", op.name, err)
				}
				err = unix.Renameat(stageFD, op.stageName, int(parentFile.Fd()), base)
			}
			if errors.Is(err, unix.EXDEV) {
				err = fallbackCopyStaged(ctx, f, filepath.Join(stageDir, op.stageName), resolved, h, copyBuf)
			}
			if err != nil {
				return fmt.Errorf("write %q: %w", op.name, err)
			}
			rc.invalidatePrefix(op.name)
			rc.invalidatePrefix(resolved)
		}
	}
	closeCachedParent()

	if err := applyHardlinks(f, rc, l.links); err != nil {
		return err
	}
	return restoreDirectories(f, rc, directories)
}

func fallbackCopyStaged(ctx context.Context, f *FS, stagedPath, resolved string, h *tar.Header, copyBuf []byte) error {
	if err := removeExisting(f, resolved, false); err != nil {
		return err
	}
	in, err := os.Open(stagedPath)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := f.Root.OpenFile(resolved, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, copyErr := io.CopyBuffer(writerOnly{out}, &contextReader{ctx: ctx, r: in}, copyBuf)
	var metaErr error
	if copyErr == nil {
		metaErr = applyFDMetadata(out, h.Uid, h.Gid, h.FileInfo().Mode(), h.ModTime, h.Xattrs)
	}
	return errors.Join(copyErr, metaErr, out.Close())
}

func applyHardlinks(f *FS, rc *resolveCache, links []*tar.Header) error {
	for len(links) > 0 {
		var unresolved []*tar.Header
		for _, h := range links {
			name, err := archivePath(h.Name)
			if err != nil {
				return err
			}
			target, err := archivePath(h.Linkname)
			if err != nil {
				return err
			}
			source, err := rc.resolveParentChild(target)
			if err != nil {
				return err
			}
			if _, err := f.Root.Lstat(source); errors.Is(err, fs.ErrNotExist) {
				unresolved = append(unresolved, h)
				continue
			} else if err != nil {
				return err
			}
			if _, err := rc.mkdirAll(path.Dir(name), 0o755); err != nil {
				return err
			}
			dest, err := rc.resolveParentChild(name)
			if err != nil {
				return err
			}
			removed, err := removeExistingTracked(f, dest, false)
			if err != nil {
				return err
			}
			if removed {
				rc.invalidatePrefix(name)
				rc.invalidatePrefix(dest)
			}
			if err := f.Root.Link(source, dest); err != nil {
				return fmt.Errorf("link %q to %q: %w", name, target, err)
			}
		}
		if len(unresolved) == len(links) {
			return fmt.Errorf("unresolved archive hardlink %q", unresolved[0].Name)
		}
		links = unresolved
	}
	return nil
}

func restoreDirectories(f *FS, rc *resolveCache, directories []*tar.Header) error {
	for i := len(directories) - 1; i >= 0; i-- {
		h := directories[i]
		name, err := rc.resolveDir(h.Name)
		if err != nil {
			return err
		}
		if err := metadata(f, name, h); err != nil {
			return fmt.Errorf("restore directory %q: %w", name, err)
		}
	}
	return nil
}

func removeExistingTracked(f *FS, name string, directory bool) (bool, error) {
	info, err := f.Root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if directory && info.IsDir() {
		return false, nil
	}
	return true, f.Root.RemoveAll(name)
}

func walkTar(ctx context.Context, open func() (io.ReadCloser, error), visit func(*tar.Header, io.Reader) error) error {
	r, err := open()
	if err != nil {
		return err
	}
	in := &contextReader{ctx: ctx, r: r}
	tr := tar.NewReader(in)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			// Padding follows the last entry. Read all of it, since a layer
			// that is still downloading verifies its digest on Close.
			_, err := io.Copy(io.Discard, in)
			return cmp.Or(err, r.Close())
		}
		if err != nil {
			return cmp.Or(err, r.Close())
		}
		switch h.Typeflag {
		case tar.TypeChar, tar.TypeBlock, tar.TypeFifo:
			// A user namespace cannot create devices, and RUN mounts its own /dev.
			// Named pipes have no content.
			continue
		case tar.TypeXGlobalHeader:
			continue
		}
		if err := visit(h, tr); err != nil {
			return cmp.Or(err, r.Close())
		}
	}
}

// writerOnly hides os.File.ReadFrom so io.CopyBuffer uses the caller's reusable
// buffer instead of os.File.ReadFrom falling back to an unpooled 32 KiB allocation
// for non-file readers like *tar.Reader.
type writerOnly struct{ io.Writer }

func writeTarEntry(f *FS, rc *resolveCache, name string, h *tar.Header, r io.Reader, copyBuf []byte) error {
	resolvedParent, err := rc.mkdirAll(path.Dir(name), 0o755)
	if err != nil {
		return err
	}
	base := path.Base(name)
	resolved := base
	if resolvedParent != "." {
		resolved = resolvedParent + "/" + base
	}
	switch h.Typeflag {
	case tar.TypeDir:
		removed, err := removeExistingTracked(f, resolved, true)
		if err != nil {
			return err
		}
		if removed {
			rc.invalidatePrefix(name)
			rc.invalidatePrefix(resolved)
		}
		return f.Root.MkdirAll(resolved, 0o755)
	case tar.TypeSymlink:
		if _, err := removeExistingTracked(f, resolved, false); err != nil {
			return err
		}
		rc.invalidatePrefix(name)
		rc.invalidatePrefix(resolved)
		if err := f.Root.Symlink(h.Linkname, resolved); err != nil {
			return err
		}
		return f.Root.Lchown(resolved, h.Uid, h.Gid)
	case tar.TypeReg, tar.TypeRegA:
		out, err := f.Root.OpenFile(resolved, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, fs.ErrExist) {
			if rmErr := removeExisting(f, resolved, false); rmErr != nil {
				return rmErr
			}
			rc.invalidatePrefix(name)
			rc.invalidatePrefix(resolved)
			out, err = f.Root.OpenFile(resolved, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		}
		if err != nil {
			return err
		}
		_, copyErr := io.CopyBuffer(writerOnly{out}, r, copyBuf)
		var metaErr error
		if copyErr == nil {
			metaErr = applyFDMetadata(out, h.Uid, h.Gid, h.FileInfo().Mode(), h.ModTime, h.Xattrs)
		}
		return errors.Join(copyErr, metaErr, out.Close())
	default:
		return fmt.Errorf("unsupported archive entry type %d", h.Typeflag)
	}
}

func metadata(f *FS, name string, h *tar.Header) error {
	if err := f.Root.Chown(name, h.Uid, h.Gid); err != nil {
		return err
	}
	if err := f.Root.Chmod(name, h.FileInfo().Mode()); err != nil {
		return err
	}
	stamp := h.ModTime
	if stamp.IsZero() {
		stamp = time.Unix(0, 0)
	}
	if err := f.Root.Chtimes(name, stamp, stamp); err != nil {
		return err
	}
	if len(h.Xattrs) == 0 {
		return nil
	}
	file, err := f.Root.Open(name)
	if err != nil {
		return err
	}
	defer file.Close()
	for key, value := range h.Xattrs {
		if strings.HasPrefix(key, "trusted.overlay.") || strings.HasPrefix(key, "user.overlay.") {
			return fmt.Errorf("archive supplies private overlay attribute %q", key)
		}
		if err := unix.Fsetxattr(int(file.Fd()), key, []byte(value), 0); err != nil {
			return fmt.Errorf("restore attribute %q: %w", key, err)
		}
	}
	return nil
}
