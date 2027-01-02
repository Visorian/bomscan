package rootfs

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"golang.org/x/sys/unix"
)

const (
	digestBatchEntries     = 64
	digestMaxInlineBytes   = 1 << 20
	digestBatchInlineLimit = 4 << 20
	digestMaxPoolCap       = 8 << 20
)

var (
	digestEpoch   = time.Unix(0, 0).UTC()
	tarEOFTrailer [1024]byte
	digestBufPool = sync.Pool{
		New: func() any {
			return bytes.NewBuffer(make([]byte, 0, 128*1024))
		},
	}
)

// Digest identifies the completed filesystem using a normalized tar stream.
// The stream is hashed directly and is never materialized or compressed.
// Metadata reads, small-file reads, and per-entry tar framing run in a bounded
// worker pool while entries are hashed strictly in canonical lexical walk order,
// producing a digest byte-for-byte identical to writeTar.
func Digest(ctx context.Context, root string) (v1.Hash, error) {
	workers := min(max(runtime.NumCPU()/2, 2), 8)
	if runtime.NumCPU() <= 1 {
		h := sha256.New()
		if err := writeTar(ctx, root, h); err != nil {
			return v1.Hash{}, err
		}
		return v1.Hash{Algorithm: "sha256", Hex: hex.EncodeToString(h.Sum(nil))}, nil
	}
	return digestParallel(ctx, root, workers)
}

type inode struct {
	dev uint64
	ino uint64
}

type walkEntry struct {
	path  string
	name  string
	entry fs.DirEntry
}

type deferredTarEntry struct {
	path   string
	header *tar.Header
	ino    inode
	nlink  uint64
	isReg  bool
}

type encodedPart struct {
	start    int
	end      int
	deferred *deferredTarEntry
}

type digestBatch struct {
	entries []walkEntry
	parts   []encodedPart
	buf     *bytes.Buffer
	err     error
	done    chan struct{}
}

// isSocket reports what stays out of a stage, since an image layer cannot hold it.
// Later instructions of the stage still see it.
func isSocket(mode fs.FileMode) bool { return mode&fs.ModeSocket != 0 }

func walkChildPrefix(root string) string {
	if root == "" {
		return ""
	}
	cleaned := filepath.Clean(root)
	if cleaned == "." {
		return ""
	}
	if cleaned == string(filepath.Separator) {
		return cleaned
	}
	return cleaned + string(filepath.Separator)
}

func relativeTarName(root, childPrefix, fullPath string) (string, bool, error) {
	if fullPath == root {
		return "", true, nil
	}
	if childPrefix != "" {
		if rel, ok := strings.CutPrefix(fullPath, childPrefix); ok && rel != "" {
			return rel, false, nil
		}
	}
	rel, err := filepath.Rel(root, fullPath)
	if err != nil || rel == "." {
		return "", rel == ".", err
	}
	return rel, false, nil
}

func buildTarHeader(path, name string, entry fs.DirEntry, xattrBuf *[]byte, noXattrs *atomic.Bool) (*tar.Header, *syscall.Stat_t, bool, error) {
	info, err := entry.Info()
	if err != nil {
		return nil, nil, false, err
	}
	var link string
	if info.Mode()&os.ModeSymlink != 0 {
		link, err = os.Readlink(path)
		if err != nil {
			return nil, nil, false, err
		}
	}
	header, err := tar.FileInfoHeader(info, link)
	if err != nil {
		return nil, nil, false, fmt.Errorf("export %s: %w", name, err)
	}
	header.Name = filepath.ToSlash(name)
	header.ModTime, header.AccessTime, header.ChangeTime = digestEpoch, time.Time{}, time.Time{}
	header.Uname, header.Gname = "", ""
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, nil, false, fmt.Errorf("export %s: missing Linux file metadata", name)
	}
	header.Uid, header.Gid = int(stat.Uid), int(stat.Gid)
	if info.Mode()&os.ModeDevice != 0 {
		header.Devmajor, header.Devminor = int64(unix.Major(uint64(stat.Rdev))), int64(unix.Minor(uint64(stat.Rdev)))
	}
	if noXattrs == nil || !noXattrs.Load() {
		var unsupported bool
		header.Xattrs, unsupported, err = xattrs(path, xattrBuf)
		if err != nil {
			return nil, nil, false, err
		}
		if unsupported && noXattrs != nil {
			noXattrs.Store(true)
		}
	}
	return header, stat, info.Mode().IsRegular(), nil
}

func digestParallel(ctx context.Context, root string, workers int) (v1.Hash, error) {
	childPrefix := walkChildPrefix(root)
	workCtx, cancelWork := context.WithCancel(ctx)
	defer cancelWork()

	queueDepth := workers * 2
	jobs := make(chan *digestBatch, queueDepth)
	ordered := make(chan *digestBatch, queueDepth)

	var noXattrs atomic.Bool
	var workerWg sync.WaitGroup
	workerWg.Add(workers)
	for range workers {
		go func() {
			defer workerWg.Done()
			xattrBuf := make([]byte, 4096)
			copyBuf := make([]byte, 128*1024)
			for batch := range jobs {
				encodeDigestBatch(workCtx, batch, &xattrBuf, copyBuf, &noXattrs)
				close(batch.done)
			}
		}()
	}

	var walkErr error
	var walkWg sync.WaitGroup
	walkWg.Add(1)
	go func() {
		defer walkWg.Done()
		defer close(ordered)
		defer close(jobs)

		pending := make([]walkEntry, 0, digestBatchEntries)
		dispatch := func() error {
			if len(pending) == 0 {
				return nil
			}
			batch := &digestBatch{
				entries: pending,
				done:    make(chan struct{}),
			}
			pending = make([]walkEntry, 0, digestBatchEntries)
			select {
			case ordered <- batch:
			case <-workCtx.Done():
				return workCtx.Err()
			}
			select {
			case jobs <- batch:
			case <-workCtx.Done():
				// Batch is already in ordered; mark done with cancel err so
				// a concurrent consumer can never hang on <-batch.done.
				batch.err = workCtx.Err()
				close(batch.done)
				return workCtx.Err()
			}
			return nil
		}

		walkErr = filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err := workCtx.Err(); err != nil {
				return err
			}
			if err != nil {
				return err
			}
			name, skip, relErr := relativeTarName(root, childPrefix, path)
			if relErr != nil || skip || isSocket(entry.Type()) {
				return relErr
			}
			pending = append(pending, walkEntry{path: path, name: name, entry: entry})
			if len(pending) >= digestBatchEntries {
				return dispatch()
			}
			return nil
		})
		if walkErr == nil {
			walkErr = dispatch()
		}
	}()

	h := sha256.New()
	tw := tar.NewWriter(h)
	seen := make(map[inode]string)
	streamBuf := make([]byte, 256*1024)

	var consumeErr error
	for batch := range ordered {
		<-batch.done
		if consumeErr == nil {
			if batch.err != nil {
				consumeErr = batch.err
				cancelWork()
			} else if err := consumeDigestBatch(workCtx, h, tw, seen, streamBuf, batch); err != nil {
				consumeErr = err
				cancelWork()
			}
		}
		if batch.buf != nil {
			if batch.buf.Cap() <= digestMaxPoolCap {
				batch.buf.Reset()
				digestBufPool.Put(batch.buf)
			}
			batch.buf = nil
		}
	}

	walkWg.Wait()
	workerWg.Wait()

	if consumeErr != nil {
		return v1.Hash{}, consumeErr
	}
	if walkErr != nil {
		return v1.Hash{}, walkErr
	}
	if err := ctx.Err(); err != nil {
		return v1.Hash{}, err
	}
	if _, err := h.Write(tarEOFTrailer[:]); err != nil {
		return v1.Hash{}, err
	}
	return v1.Hash{Algorithm: "sha256", Hex: hex.EncodeToString(h.Sum(nil))}, nil
}

func encodeDigestBatch(ctx context.Context, batch *digestBatch, xattrBuf *[]byte, copyBuf []byte, noXattrs *atomic.Bool) {
	if err := ctx.Err(); err != nil {
		batch.err = err
		return
	}
	buf := digestBufPool.Get().(*bytes.Buffer)
	buf.Reset()
	batch.buf = buf
	tw := tar.NewWriter(buf)

	chunkStart := 0
	flushChunk := func() {
		if buf.Len() > chunkStart {
			batch.parts = append(batch.parts, encodedPart{start: chunkStart, end: buf.Len()})
			chunkStart = buf.Len()
		}
	}

	var inlinedBytes int64
	for _, item := range batch.entries {
		if err := ctx.Err(); err != nil {
			batch.err = err
			return
		}
		header, stat, isReg, err := buildTarHeader(item.path, item.name, item.entry, xattrBuf, noXattrs)
		if err != nil {
			batch.err = err
			return
		}
		if isReg && (stat.Nlink > 1 || header.Size > digestMaxInlineBytes || inlinedBytes+header.Size > digestBatchInlineLimit) {
			flushChunk()
			batch.parts = append(batch.parts, encodedPart{
				deferred: &deferredTarEntry{
					path:   item.path,
					header: header,
					ino:    inode{uint64(stat.Dev), stat.Ino},
					nlink:  uint64(stat.Nlink),
					isReg:  true,
				},
			})
			continue
		}
		if err := tw.WriteHeader(header); err != nil {
			batch.err = err
			return
		}
		if header.Typeflag == tar.TypeReg || header.Typeflag == tar.TypeRegA {
			f, err := os.Open(item.path)
			if err != nil {
				batch.err = err
				return
			}
			_, copyErr := io.CopyBuffer(tw, &contextReader{ctx, f}, copyBuf)
			if err := errors.Join(copyErr, f.Close()); err != nil {
				batch.err = err
				return
			}
			inlinedBytes += header.Size
		}
		if err := tw.Flush(); err != nil {
			batch.err = err
			return
		}
	}
	flushChunk()
}

func consumeDigestBatch(ctx context.Context, h io.Writer, tw *tar.Writer, seen map[inode]string, copyBuf []byte, batch *digestBatch) error {
	var raw []byte
	if batch.buf != nil {
		raw = batch.buf.Bytes()
	}
	for _, part := range batch.parts {
		if err := ctx.Err(); err != nil {
			return err
		}
		if part.deferred == nil {
			if _, err := h.Write(raw[part.start:part.end]); err != nil {
				return err
			}
			continue
		}
		d := part.deferred
		header := d.header
		if d.isReg && d.nlink > 1 {
			if first, exists := seen[d.ino]; exists {
				header.Typeflag, header.Linkname, header.Size = tar.TypeLink, first, 0
			} else {
				seen[d.ino] = header.Name
			}
		}
		if err := tw.WriteHeader(header); err != nil {
			return err
		}
		if header.Typeflag == tar.TypeReg || header.Typeflag == tar.TypeRegA {
			f, err := os.Open(d.path)
			if err != nil {
				return err
			}
			_, copyErr := io.CopyBuffer(tw, &contextReader{ctx, f}, copyBuf)
			if err := errors.Join(copyErr, f.Close()); err != nil {
				return err
			}
		}
		if err := tw.Flush(); err != nil {
			return err
		}
	}
	return nil
}

func writeTar(ctx context.Context, root string, writer io.Writer) error {
	tw := tar.NewWriter(writer)
	seen := make(map[inode]string)
	copyBuf := make([]byte, 256*1024)
	xattrBuf := make([]byte, 4096)
	var noXattrs atomic.Bool
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if walkErr != nil {
			return walkErr
		}
		name, err := filepath.Rel(root, path)
		if err != nil || name == "." || isSocket(entry.Type()) {
			return err
		}
		header, stat, isReg, err := buildTarHeader(path, name, entry, &xattrBuf, &noXattrs)
		if err != nil {
			return err
		}
		if isReg && stat.Nlink > 1 {
			key := inode{uint64(stat.Dev), stat.Ino}
			if first, exists := seen[key]; exists {
				header.Typeflag, header.Linkname, header.Size = tar.TypeLink, first, 0
			} else {
				seen[key] = header.Name
			}
		}
		if err := tw.WriteHeader(header); err != nil {
			return err
		}
		if header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeRegA {
			return nil
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		_, copyErr := io.CopyBuffer(tw, &contextReader{ctx, f}, copyBuf)
		return errors.Join(copyErr, f.Close())
	})
	return errors.Join(err, tw.Close())
}

func xattrs(path string, buf *[]byte) (map[string]string, bool, error) {
	n, err := unix.Llistxattr(path, *buf)
	if errors.Is(err, unix.ERANGE) {
		size, sizeErr := unix.Llistxattr(path, nil)
		if sizeErr != nil {
			if errors.Is(sizeErr, unix.ENOTSUP) {
				return nil, true, nil
			}
			return nil, false, sizeErr
		}
		if size == 0 {
			return nil, false, nil
		}
		*buf = make([]byte, size)
		n, err = unix.Llistxattr(path, *buf)
	}
	if errors.Is(err, unix.ENOTSUP) {
		return nil, true, nil
	}
	if err != nil || n == 0 {
		return nil, false, err
	}
	names := (*buf)[:n]
	var attrs map[string]string
	for _, name := range strings.Split(string(names), "\x00") {
		if name == "" || strings.HasPrefix(name, "trusted.overlay.") || strings.HasPrefix(name, "user.overlay.") {
			continue
		}
		size, err := unix.Lgetxattr(path, name, nil)
		if err != nil {
			return nil, false, err
		}
		value := make([]byte, size)
		size, err = unix.Lgetxattr(path, name, value)
		if err != nil {
			return nil, false, err
		}
		if attrs == nil {
			attrs = make(map[string]string)
		}
		attrs[name] = string(value[:size])
	}
	return attrs, false, nil
}
