package rootfs

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/klauspost/compress/zstd"
	"github.com/vahid-sohrabloo/fastcompress/gzip"
	"golang.org/x/sys/unix"
)

// resolveCache caches verified non-symlink directory resolutions inside a
// single quiescent FS pass, avoiding repeated O(depth) Lstat walks from root.
type resolveCache struct {
	mu       sync.RWMutex
	f        *FS
	dirs     map[string]string
	prefixes map[string]struct{}
}

func newResolveCache(f *FS) *resolveCache {
	return &resolveCache{
		f:        f,
		dirs:     map[string]string{".": ".", "": "."},
		prefixes: make(map[string]struct{}),
	}
}

func addPathPrefixes(m map[string]struct{}, p string) {
	for p != "" && p != "." {
		m[p] = struct{}{}
		p = path.Dir(p)
	}
}

func (c *resolveCache) remember(clean, resolved string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.dirs[clean] = resolved
	addPathPrefixes(c.prefixes, clean)
	addPathPrefixes(c.prefixes, resolved)
}

func (c *resolveCache) invalidatePrefix(clean string) {
	if c == nil {
		return
	}
	clean = strings.TrimPrefix(path.Clean("/"+clean), "/")
	c.mu.Lock()
	defer c.mu.Unlock()
	if clean == "" || clean == "." {
		clear(c.dirs)
		clear(c.prefixes)
		c.dirs["."] = "."
		c.dirs[""] = "."
		return
	}
	if _, tracked := c.prefixes[clean]; !tracked {
		return
	}
	prefix := clean + "/"
	for k, v := range c.dirs {
		if k == clean || strings.HasPrefix(k, prefix) || v == clean || strings.HasPrefix(v, prefix) {
			delete(c.dirs, k)
		}
	}
	clear(c.prefixes)
	for k, v := range c.dirs {
		if k != "." && k != "" {
			addPathPrefixes(c.prefixes, k)
			addPathPrefixes(c.prefixes, v)
		}
	}
}

func (c *resolveCache) resolveDir(name string) (string, error) {
	clean := strings.TrimPrefix(path.Clean("/"+name), "/")
	if clean == "" {
		clean = "."
	}
	c.mu.RLock()
	cached, ok := c.dirs[clean]
	c.mu.RUnlock()
	if ok {
		return cached, nil
	}
	resolved, err := c.f.Resolve(clean, true)
	if err != nil {
		return "", err
	}
	// Cache only when the resolved target already exists as a real directory.
	if info, statErr := c.f.Root.Lstat(resolved); statErr == nil && info.IsDir() {
		c.remember(clean, resolved)
	}
	return resolved, nil
}

func (c *resolveCache) mkdirAll(name string, mode os.FileMode) (string, error) {
	clean := strings.TrimPrefix(path.Clean("/"+name), "/")
	if clean == "" || clean == "." {
		return ".", nil
	}
	c.mu.RLock()
	cached, ok := c.dirs[clean]
	c.mu.RUnlock()
	if ok {
		return cached, nil
	}
	resolved, err := c.f.Resolve(clean, true)
	if err != nil {
		return "", err
	}
	if err := c.f.Root.MkdirAll(resolved, mode.Perm()); err != nil {
		return "", err
	}
	c.remember(clean, resolved)
	return resolved, nil
}

// resolveParentChild resolves name without following its final component, using
// the cached real directory path for name's parent whenever possible.
func (c *resolveCache) resolveParentChild(name string) (string, error) {
	clean := strings.TrimPrefix(path.Clean("/"+name), "/")
	if clean == "" || clean == "." {
		return ".", nil
	}
	parent := path.Dir(clean)
	base := path.Base(clean)
	if parent == "." {
		return base, nil
	}
	resolvedParent, err := c.resolveDir(parent)
	if err != nil {
		return "", err
	}
	if resolvedParent == "." {
		return base, nil
	}
	return resolvedParent + "/" + base, nil
}

// applyFDMetadata applies ownership, mode, timestamps, and optional xattrs
// directly to an open regular file descriptor, avoiding 3-4 extra path walks.
func applyFDMetadata(out *os.File, owner, group int, mode fs.FileMode, modTime time.Time, xattrs map[string]string) error {
	fd := int(out.Fd())
	if err := unix.Fchown(fd, owner, group); err != nil {
		return err
	}
	if err := unix.Fchmod(fd, syscallMode(mode)); err != nil {
		return err
	}
	if modTime.IsZero() {
		modTime = time.Unix(0, 0)
	}
	ts := [2]unix.Timespec{
		unix.NsecToTimespec(modTime.UnixNano()),
		unix.NsecToTimespec(modTime.UnixNano()),
	}
	if err := futimensFD(fd, &ts); err != nil {
		return err
	}
	for key, value := range xattrs {
		if strings.HasPrefix(key, "trusted.overlay.") || strings.HasPrefix(key, "user.overlay.") {
			return fmt.Errorf("archive supplies private overlay attribute %q", key)
		}
		if err := unix.Fsetxattr(fd, key, []byte(value), 0); err != nil {
			return fmt.Errorf("restore attribute %q: %w", key, err)
		}
	}
	return nil
}

func syscallMode(m fs.FileMode) uint32 {
	out := uint32(m.Perm())
	if m&fs.ModeSetuid != 0 {
		out |= unix.S_ISUID
	}
	if m&fs.ModeSetgid != 0 {
		out |= unix.S_ISGID
	}
	if m&fs.ModeSticky != 0 {
		out |= unix.S_ISVTX
	}
	return out
}

func futimensFD(fd int, ts *[2]unix.Timespec) error {
	for {
		_, _, errno := unix.Syscall6(unix.SYS_UTIMENSAT, uintptr(fd), 0, uintptr(unsafe.Pointer(ts)), 0, 0, 0)
		if errno == unix.EINTR {
			continue
		}
		if errno != 0 {
			return errno
		}
		return nil
	}
}

// copyRegularFD copies a regular file from in to out using FICLONE (CoW reflink)
// when supported, then kernel copy_file_range, falling back to io.CopyBuffer.
func copyRegularFD(ctx context.Context, out, in *os.File, size int64, copyBuf []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if size == 0 {
		return nil
	}
	inFD := int(in.Fd())
	outFD := int(out.Fd())
	// Fast CoW clone on filesystems that support it (btrfs, xfs).
	if err := unix.IoctlFileClone(outFD, inFD); err == nil {
		return nil
	}
	// Kernel-space copy_file_range in 4 MiB chunks so context cancellation stays responsive.
	const maxChunk = 4 << 20
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, err := unix.CopyFileRange(inFD, nil, outFD, nil, maxChunk, 0)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if errors.Is(err, unix.EXDEV) || errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EPERM) {
				_, copyErr := io.CopyBuffer(writerOnly{out}, &contextReader{ctx: ctx, r: in}, copyBuf)
				return copyErr
			}
			return err
		}
		if n == 0 {
			return nil
		}
	}
}

func sameDevicePath(a, b string) bool {
	sa, errA := os.Stat(a)
	sb, errB := os.Stat(b)
	if errA != nil || errB != nil {
		return false
	}
	sta, okA := sa.Sys().(*syscall.Stat_t)
	stb, okB := sb.Sys().(*syscall.Stat_t)
	return okA && okB && sta.Dev == stb.Dev
}

// decompress returns nil if br has neither gzip nor zstd data.
func decompress(br *bufio.Reader, rc io.Closer) (io.ReadCloser, error) {
	magic, _ := br.Peek(4)
	switch {
	case len(magic) >= 2 && magic[0] == 0x1f && magic[1] == 0x8b:
		gz, err := gzip.NewReader(br)
		if err != nil {
			_ = rc.Close()
			return nil, err
		}
		return &compositeReadCloser{Reader: gz, closers: []io.Closer{gz, rc}}, nil
	case len(magic) >= 4 && magic[0] == 0x28 && magic[1] == 0xb5 && magic[2] == 0x2f && magic[3] == 0xfd:
		dec, err := zstd.NewReader(br, zstd.WithDecoderConcurrency(1))
		if err != nil {
			_ = rc.Close()
			return nil, err
		}
		return &zstdReadCloser{dec: dec, underlying: rc}, nil
	}
	return nil, nil
}

// OpenLayerTar streams the layer as tar, detecting gzip and zstd by their magic bytes.
func OpenLayerTar(layer v1.Layer) (io.ReadCloser, error) {
	rc, err := layer.Compressed()
	if err != nil {
		return layer.Uncompressed()
	}
	br := bufio.NewReaderSize(rc, 256*1024)
	_, peekErr := br.Peek(4)
	if peekErr != nil && !errors.Is(peekErr, io.EOF) && !errors.Is(peekErr, bufio.ErrBufferFull) {
		_ = rc.Close()
		return layer.Uncompressed()
	}
	if tar, err := decompress(br, rc); tar != nil || err != nil {
		return tar, err
	}
	mt, _ := layer.MediaType()
	switch mt {
	case types.OCIUncompressedLayer, types.DockerUncompressedLayer, "":
		return &compositeReadCloser{Reader: br, closers: []io.Closer{rc}}, nil
	default:
		// Unrecognized compression or empty layer; fall back to go-containerregistry.
		_ = rc.Close()
		return layer.Uncompressed()
	}
}

type compositeReadCloser struct {
	io.Reader
	closers []io.Closer
}

func (c *compositeReadCloser) Close() error {
	var err error
	for _, cl := range c.closers {
		err = errors.Join(err, cl.Close())
	}
	return err
}

type zstdReadCloser struct {
	dec        *zstd.Decoder
	underlying io.Closer
}

func (z *zstdReadCloser) Read(p []byte) (int, error) { return z.dec.Read(p) }
func (z *zstdReadCloser) Close() error {
	z.dec.Close()
	return z.underlying.Close()
}
