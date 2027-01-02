package rootfs

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"

	"github.com/moby/patternmatcher"
	"golang.org/x/sync/errgroup"
	"golang.org/x/sys/unix"
)

// ErrFallbackCopy signals that a direct layer copy needs the mounted overlay view.
var ErrFallbackCopy = errors.New("fallback to mounted copy")

type entry struct {
	// selectSources resolves the source root before walking. Nested symlinks
	// are entries, never parents, so this path needs no further resolution.
	name  string
	info  fs.FileInfo
	check *inputStamp
	// parent marks a directory that is not selected itself but holds something that
	// is. .dockerignore can exclude it, so other instructions may not see it.
	parent bool
}

// selection names a COPY source as written and the root its entries were read from.
// They differ when the source is a symlink: BuildKit copies the link's target under the
// link's name, while links nested inside the source stay links.
type selection struct {
	name    string
	root    string
	info    fs.FileInfo
	entries []entry
}

type CopyOptions struct {
	UID, GID int           // Negative values preserve source ownership.
	Mode     *fs.FileMode  // nil preserves source permissions, including executable bits.
	Link     bool          // Copy to a fresh layer, independent of the lower filesystem.
	Unpack   bool          // Extract sources that are tar archives into the destination.
	Chown    bool          // UID and GID were requested, so unpacked files take them too.
	Remapped *atomic.Int64 // If set, unpacked files of other owners go to root and are counted.
}

// Sources names the files that COPY and ADD read.
type Sources struct {
	Paths   []string
	Exclude []string // Patterns below each source directory to leave out.
	Parents bool     // Keep the directories in each path, from its "/./" on if it has one.
}

func (s Sources) partial() bool { return s.Parents || len(s.Exclude) > 0 }

func (s Sources) key() string {
	key := strings.Join(s.Paths, "\x00")
	if s.partial() {
		key += fmt.Sprintf("\x00%v %q", s.Parents, s.Exclude)
	}
	return key
}

const GlobCharacters = "*?[\\"

// Literal quotes a path so that it only matches itself.
func Literal(name string) string {
	return strings.NewReplacer("*", `\*`, "?", `\?`, "[", `\[`, `\`, `\\`).Replace(name)
}

func (o CopyOptions) owner(info fs.FileInfo) (int, int) {
	uid, gid := ownership(info)
	if o.UID >= 0 {
		uid = o.UID
	}
	if o.GID >= 0 {
		gid = o.GID
	}
	return uid, gid
}

func (o CopyOptions) mode(info fs.FileInfo) fs.FileMode {
	if o.Mode != nil {
		return *o.Mode
	}
	return info.Mode()
}

func Copy(ctx context.Context, sourceRoot, destRoot string, sources Sources, destination string, opts CopyOptions, matcher *patternmatcher.PatternMatcher) error {
	source, err := Open(sourceRoot)
	if err != nil {
		return err
	}
	defer source.Close()
	dest, err := Open(destRoot)
	if err != nil {
		return err
	}
	defer dest.Close()
	selected, err := selectSources(ctx, source, sources, matcher, true)
	if err != nil {
		return err
	}
	return copySelected(ctx, source, dest, selected, destination, opts, false)
}

type regCopyJob struct {
	from          string
	name          string
	info          fs.FileInfo
	check         *inputStamp
	opts          CopyOptions
	xattrs        map[string]string
	verifyContent bool
}

type hardlinkJob struct {
	source string
	dest   string
}

func copySelected(ctx context.Context, source, dest *FS, selected []selection, destination string, opts CopyOptions, verifyContent bool) error {
	if len(selected) == 0 {
		return nil
	}
	directory := strings.HasSuffix(destination, "/")
	resolved, err := dest.Resolve(destination, true)
	if err != nil {
		return err
	}
	if info, err := dest.Root.Stat(resolved); err == nil {
		directory = directory || info.IsDir()
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	// BuildKit writes to the target of a link at the destination. It creates
	// destination directories separately from the source tree. Apply ownership and
	// modes only to new parents, after copying so even a restrictive --chmod leaves
	// them traversable during the copy.
	var parents []string
	unpacked := false
	destination = resolved
	parent := path.Dir(resolved)
	if directory || selected[0].info.IsDir() {
		parent = resolved
	}
	for ; parent != "."; parent = path.Dir(parent) {
		if info, err := dest.Root.Lstat(parent); err == nil {
			if !info.IsDir() {
				return fmt.Errorf("COPY destination %q is not a directory", parent)
			}
			break
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		parents = append(parents, parent)
	}
	dstRC := newResolveCache(dest)
	links := make(map[fileIdentity]string)

	var regJobs []regCopyJob
	var hardlinks []hardlinkJob
	pendingTargets := make(map[string]struct{})

	flushBatch := func() error {
		if len(regJobs) > 0 {
			if err := runRegCopyJobs(ctx, source, dest, regJobs); err != nil {
				return err
			}
			regJobs = regJobs[:0]
		}
		for _, hl := range hardlinks {
			if err := dest.Root.Link(hl.source, hl.dest); err != nil {
				return err
			}
		}
		hardlinks = hardlinks[:0]
		clear(pendingTargets)
		return nil
	}

	verify := func(e entry) error {
		if e.check == nil {
			return nil
		}
		info, err := source.Root.Lstat(e.name)
		if err == nil && !e.check.sameMetadata(info) {
			err = changedInput(e.name)
		}
		return err
	}

	for _, sel := range selected {
		if opts.Unpack && sel.info.Mode().IsRegular() {
			err := verify(sel.entries[0])
			archive := false
			if err == nil {
				archive, err = unpackArchive(ctx, source, dest, sel.entries[0], destination, opts)
			}
			if err != nil {
				return fmt.Errorf("unpack %q to %q: %w", sel.name, destination, err)
			}
			if archive {
				unpacked = true
				directory = true
				dstRC.invalidatePrefix(".")
				continue
			}
		}
		base := destination
		if !sel.info.IsDir() && directory {
			base = path.Join(destination, path.Base(sel.name))
		}
		var directories []struct {
			name string
			info fs.FileInfo
		}
		for _, e := range sel.entries {
			if err := ctx.Err(); err != nil {
				return err
			}
			relative := strings.TrimPrefix(strings.TrimPrefix(e.name, sel.root), "/")
			if sel.root == "." {
				relative = e.name
			}
			target := path.Join(base, relative)
			cleanTarget := strings.TrimPrefix(path.Clean("/"+target), "/")
			var name string
			if cleanTarget == "" {
				name = "."
			} else {
				resolvedParent, err := dstRC.mkdirAll(path.Dir(cleanTarget), 0o755)
				if err != nil {
					return fmt.Errorf("copy %q to %q: %w", e.name, target, err)
				}
				targetBase := path.Base(cleanTarget)
				name = targetBase
				if resolvedParent != "." {
					name = resolvedParent + "/" + targetBase
				}
			}
			if _, colliding := pendingTargets[name]; colliding {
				if err := flushBatch(); err != nil {
					return err
				}
			}
			if err := verify(e); err != nil {
				return fmt.Errorf("copy %q to %q: %w", e.name, target, err)
			}
			switch {
			case e.info.IsDir():
				removed, err := removeExistingTracked(dest, name, true)
				if err != nil {
					return fmt.Errorf("copy %q to %q: %w", e.name, target, err)
				}
				if removed {
					dstRC.invalidatePrefix(target)
					dstRC.invalidatePrefix(name)
				}
				if err := dest.MkdirAllExact(name, 0o755); err != nil {
					return fmt.Errorf("copy %q to %q: %w", e.name, target, err)
				}
				// Children can reuse the directory we just created or verified.
				dstRC.remember(cleanTarget, name)
				if e.name == sel.root {
					continue // Only what is in the source directory keeps its metadata.
				}
				directories = append(directories, struct {
					name string
					info fs.FileInfo
				}{target, e.info})
			case e.info.Mode()&os.ModeSymlink != 0:
				if _, err := removeExistingTracked(dest, name, false); err != nil {
					return fmt.Errorf("copy %q to %q: %w", e.name, target, err)
				}
				dstRC.invalidatePrefix(target)
				dstRC.invalidatePrefix(name)
				link, err := source.Root.Readlink(e.name)
				if err != nil {
					return fmt.Errorf("copy %q to %q: %w", e.name, target, err)
				}
				if e.check != nil && link != e.check.link {
					return fmt.Errorf("copy %q to %q: %w", e.name, target, changedInput(e.name))
				}
				if err := dest.Root.Symlink(link, name); err != nil {
					return fmt.Errorf("copy %q to %q: %w", e.name, target, err)
				}
				owner, group := opts.owner(e.info)
				if err := dest.Root.Lchown(name, owner, group); err != nil {
					return fmt.Errorf("copy %q to %q: %w", e.name, target, err)
				}
			case e.info.Mode().IsRegular():
				removed, err := removeExistingTracked(dest, name, false)
				if err != nil {
					return fmt.Errorf("copy %q to %q: %w", e.name, target, err)
				}
				if removed {
					dstRC.invalidatePrefix(target)
					dstRC.invalidatePrefix(name)
				}
				if previous, ok := firstLink(links, e.info, name); ok {
					hardlinks = append(hardlinks, hardlinkJob{source: previous, dest: name})
					pendingTargets[name] = struct{}{}
					continue
				}
				regJobs = append(regJobs, regCopyJob{
					from:          e.name,
					name:          name,
					info:          e.info,
					check:         e.check,
					opts:          opts,
					verifyContent: verifyContent,
				})
				pendingTargets[name] = struct{}{}
			default:
				return fmt.Errorf("copy %q to %q: unsupported source file mode %s", e.name, target, e.info.Mode())
			}
		}
		if err := flushBatch(); err != nil {
			return err
		}
		for i := len(directories) - 1; i >= 0; i-- {
			d := directories[i]
			name, err := dstRC.resolveDir(d.name)
			if err != nil {
				return err
			}
			if err := copyMetadata(dest, name, d.info, opts); err != nil {
				return err
			}
		}
		directory = directory || sel.info.IsDir()
	}
	for _, parent := range parents {
		if opts.UID >= 0 || opts.GID >= 0 {
			if err := dest.Root.Chown(parent, opts.UID, opts.GID); err != nil {
				return err
			}
		}
		if opts.Mode != nil && !unpacked {
			if err := dest.Root.Chmod(parent, opts.Mode.Perm()); err != nil {
				return err
			}
		}
	}
	return nil
}

func runRegCopyJobs(ctx context.Context, source, dest *FS, jobs []regCopyJob) error {
	workers := 1
	if len(jobs) > 4 {
		workers = min(len(jobs), runtime.NumCPU(), 8)
	}
	return copyRegularFiles(ctx, source, dest, workers, func(submit submitCopy) error {
		for _, job := range jobs {
			if err := submit(job); err != nil {
				return err
			}
		}
		return nil
	})
}

type submitCopy func(regCopyJob) error

func copyRegularFiles(ctx context.Context, source, dest *FS, workers int, produce func(submitCopy) error) error {
	src, err := source.Root.OpenFile(".", unix.O_PATH|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := dest.Root.OpenFile(".", unix.O_PATH|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer dst.Close()

	if workers <= 1 {
		copyBuf := make([]byte, 256*1024)
		return produce(func(job regCopyJob) error { return executeRegCopyJob(ctx, src, dst, job, copyBuf) })
	}
	g, gctx := errgroup.WithContext(ctx)
	ch := make(chan regCopyJob, workers*2)
	for range workers {
		g.Go(func() error {
			var copyBuf []byte
			for job := range ch {
				if copyBuf == nil {
					copyBuf = make([]byte, 256*1024)
				}
				if err := executeRegCopyJob(gctx, src, dst, job, copyBuf); err != nil {
					return err
				}
			}
			return nil
		})
	}
	g.Go(func() error {
		defer close(ch)
		return produce(func(job regCopyJob) error {
			select {
			case ch <- job:
				return nil
			case <-gctx.Done():
				return gctx.Err()
			}
		})
	})
	return g.Wait()
}

// Copy paths have already been resolved. openat2 checks all components
// against the pinned root in one syscall, rejecting any intervening symlinks.
func openCopyFile(root *os.File, name string, flags, mode uint64) (*os.File, error) {
	fd, err := unix.Openat2(int(root.Fd()), name, &unix.OpenHow{
		Flags:   flags | unix.O_CLOEXEC,
		Mode:    mode,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
	})
	if errors.Is(err, unix.ENOSYS) {
		fd, err = openWithoutSymlinks(root, name, flags, mode)
	}
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

func executeRegCopyJob(ctx context.Context, source, dest *os.File, job regCopyJob, copyBuf []byte) error {
	in, err := openCopyFile(source, job.from, unix.O_RDONLY, 0)
	if err != nil {
		return fmt.Errorf("copy %q to %q: %w", job.from, job.name, err)
	}
	if job.check != nil {
		info, statErr := in.Stat()
		if statErr != nil || !job.check.sameMetadata(info) {
			return fmt.Errorf("copy %q to %q: %w", job.from, job.name, errors.Join(changedInput(job.from), statErr, in.Close()))
		}
	}
	out, err := openCopyFile(dest, job.name, unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("copy %q to %q: %w", job.from, job.name, errors.Join(err, in.Close()))
	}
	var copyErr error
	if job.check != nil && job.verifyContent {
		h := sha256.New()
		_, copyErr = io.CopyBuffer(io.MultiWriter(out, h), &contextReader{ctx: ctx, r: in}, copyBuf)
		if hex.EncodeToString(h.Sum(nil)) != job.check.digest {
			copyErr = errors.Join(copyErr, changedInput(job.from))
		}
		info, statErr := in.Stat()
		if statErr != nil || !job.check.sameMetadata(info) {
			copyErr = errors.Join(copyErr, changedInput(job.from), statErr)
		}
	} else {
		copyErr = copyRegularFD(ctx, out, in, job.info.Size(), copyBuf)
		if copyErr == nil && job.check != nil {
			info, statErr := in.Stat()
			if statErr != nil || !sameExactStat(job.check.info, info) {
				copyErr = errors.Join(changedInput(job.from), statErr)
			}
		}
	}
	var metaErr error
	if copyErr == nil {
		owner, group := job.opts.owner(job.info)
		metaErr = applyFDMetadata(out, owner, group, job.opts.mode(job.info), job.info.ModTime(), job.xattrs)
	}
	if err := errors.Join(copyErr, metaErr, in.Close(), out.Close()); err != nil {
		return fmt.Errorf("copy %q to %q: %w", job.from, job.name, err)
	}
	return nil
}

// CopyFromLayers copies from immutable stage layers (top to bottom) into
// an empty, unmounted upper directory. Disjoint stages can use hardlinks.
// When stages share a base, copy the data and keep links local to the new tree.
func CopyFromLayers(ctx context.Context, srcLayers, dstLayers []string, upperDir string, sources []string, destination string, uid, gid int, ignoreOwnership bool) error {
	if len(srcLayers) == 0 || len(sources) == 0 {
		return ErrFallbackCopy
	}
	for _, layer := range srcLayers {
		if !sameDevicePath(layer, upperDir) {
			return ErrFallbackCopy
		}
	}
	if len(sources) > 1 && !strings.HasSuffix(destination, "/") {
		return ErrFallbackCopy
	}
	dstLayerSet := make(map[string]bool, len(dstLayers))
	for _, layer := range dstLayers {
		dstLayerSet[layer] = true
	}
	shared := slices.ContainsFunc(srcLayers, func(layer string) bool { return dstLayerSet[layer] })

	for _, pattern := range sources {
		if strings.ContainsAny(pattern, GlobCharacters) {
			return ErrFallbackCopy
		}
		if _, err := archivePath(strings.TrimPrefix(pattern, "/")); err != nil {
			return err
		}
	}

	dstClean := strings.TrimPrefix(path.Clean("/"+destination), "/")
	if dstClean == "" {
		dstClean = "."
	}
	if shared && (len(sources) != 1 || dstLayerSet[srcLayers[0]] || dstClean == ".") {
		return ErrFallbackCopy
	}

	// Inspect destination ancestors and target in dstLayers.
	type dirMeta struct {
		rel  string
		info fs.FileInfo
	}
	var dstAncestors []dirMeta
	dstIsDir := strings.HasSuffix(destination, "/") || len(sources) > 1
	dstExistsNonEmpty := false

	if dstClean != "." {
		parts := strings.Split(dstClean, "/")
		cur := ""
		for i, part := range parts {
			if cur == "" {
				cur = part
			} else {
				cur += "/" + part
			}
			existing, info, found, err := lookupInLayers(dstLayers, cur)
			if err != nil {
				return ErrFallbackCopy
			}
			if !found {
				if !ignoreOwnership && uid >= 0 {
					return ErrFallbackCopy // New parents take the requested owner.
				}
				break
			}
			if info.Mode()&os.ModeSymlink != 0 {
				return ErrFallbackCopy
			}
			isLast := i == len(parts)-1
			if !isLast {
				if !info.IsDir() {
					return ErrFallbackCopy
				}
				if shared {
					// Leave inherited group IDs, ACLs and extended attributes to overlayfs.
					if n, err := unix.Llistxattr(existing, nil); err != nil || n != 0 || info.Mode()&fs.ModeSetgid != 0 {
						return ErrFallbackCopy
					}
				}
				dstAncestors = append(dstAncestors, dirMeta{rel: cur, info: info})
			} else {
				if shared {
					// Merging or replacing existing entries needs the mounted view.
					return ErrFallbackCopy
				}
				if info.IsDir() {
					dstIsDir = true
					dstAncestors = append(dstAncestors, dirMeta{rel: cur, info: info})
					nonEmpty, err := dirHasEntriesInLayers(dstLayers, cur)
					if err != nil {
						return ErrFallbackCopy
					}
					dstExistsNonEmpty = nonEmpty
				} else {
					// Replacing an existing file in dstLayers: safe only for single regular file;
					// fall back to overlayfs so type replacements stay exact.
					return ErrFallbackCopy
				}
			}
		}
	} else {
		dstIsDir = true
		dstExistsNonEmpty = len(dstLayers) > 0
	}

	type linkOp struct {
		srcPath string
		dstRel  string
	}
	type symlinkOp struct {
		target string
		dstRel string
		uid    int
		gid    int
	}
	type mkdirOp struct {
		dstRel string
		info   fs.FileInfo
		uid    int
		gid    int
	}

	copied := make(map[fileIdentity]string)
	var links []linkOp
	var symlinks []symlinkOp
	var dirs []mkdirOp
	seenDirs := make(map[string]struct{})
	seenTargets := make(map[string]struct{})

	ensureDir := func(rel string) error {
		if rel == "" || rel == "." {
			return nil
		}
		if _, ok := seenDirs[rel]; ok {
			return nil
		}
		if err := os.MkdirAll(filepath.Join(upperDir, rel), 0o755); err != nil {
			return err
		}
		for cur := rel; cur != "" && cur != "."; cur = path.Dir(cur) {
			seenDirs[cur] = struct{}{}
		}
		return nil
	}

	for _, ancestor := range dstAncestors {
		if err := ensureDir(ancestor.rel); err != nil {
			return err
		}
		o, g := ownership(ancestor.info)
		dirs = append(dirs, mkdirOp{dstRel: ancestor.rel, info: ancestor.info, uid: o, gid: g})
	}

	for _, rawSrc := range sources {
		if err := ctx.Err(); err != nil {
			return err
		}
		srcClean := strings.TrimPrefix(path.Clean("/"+rawSrc), "/")
		if srcClean == "" {
			srcClean = "."
		}
		// Reject symlinks anywhere along srcClean ancestors in srcLayers.
		if srcClean != "." {
			parts := strings.Split(srcClean, "/")
			cur := ""
			for _, part := range parts {
				if cur == "" {
					cur = part
				} else {
					cur += "/" + part
				}
				_, info, found, err := lookupInLayers(srcLayers, cur)
				if err != nil {
					return ErrFallbackCopy
				}
				if !found {
					return fmt.Errorf("COPY source %q does not exist", rawSrc)
				}
				if info.Mode()&os.ModeSymlink != 0 {
					return ErrFallbackCopy
				}
			}
		}
		srcLayerPath, srcInfo, found, err := lookupInLayers(srcLayers, srcClean)
		if err != nil {
			return ErrFallbackCopy
		}
		if !found || isSocket(srcInfo.Mode()) {
			return fmt.Errorf("COPY source %q does not exist", rawSrc)
		}

		if shared {
			// Only read from the top layer. A merged tree needs the mounted view.
			if _, _, lower, err := lookupInLayers(srcLayers[1:], srcClean); err != nil || lower || !srcInfo.IsDir() {
				return ErrFallbackCopy
			}
		}
		base := dstClean
		if !srcInfo.IsDir() && dstIsDir {
			if base == "." {
				base = path.Base(srcClean)
			} else {
				base = path.Join(base, path.Base(srcClean))
			}
		}

		var enqueue submitCopy
		visitEntry := func(fullPath, relUnderSrc string, info fs.FileInfo) error {
			if isSocket(info.Mode()) {
				return nil
			}
			target := base
			if relUnderSrc != "" && relUnderSrc != "." {
				if target == "." {
					target = relUnderSrc
				} else {
					target = path.Join(target, relUnderSrc)
				}
			}
			if _, dup := seenTargets[target]; dup {
				return ErrFallbackCopy
			}
			if dstExistsNonEmpty && target != "." {
				_, existingInfo, exists, err := lookupInLayers(dstLayers, target)
				if err != nil {
					return ErrFallbackCopy
				}
				if exists {
					// Symlink or type mismatch in lower layer requires overlay whiteout/copy-up.
					if existingInfo.Mode()&os.ModeSymlink != 0 || existingInfo.IsDir() != info.IsDir() {
						return ErrFallbackCopy
					}
				}
			}
			seenTargets[target] = struct{}{}

			switch {
			case info.IsDir():
				if err := ensureDir(target); err != nil {
					return err
				}
				if relUnderSrc == "" {
					// Only what is in the source directory keeps its metadata. An
					// existing destination gets its own mode back below.
					return os.Chmod(filepath.Join(upperDir, target), 0o755)
				}
				o, g := ownership(info)
				if !ignoreOwnership {
					if uid >= 0 {
						o = uid
					}
					if gid >= 0 {
						g = gid
					}
				}
				dirs = append(dirs, mkdirOp{dstRel: target, info: info, uid: o, gid: g})
			case info.Mode()&os.ModeSymlink != 0:
				linkTarget, err := os.Readlink(fullPath)
				if err != nil {
					return err
				}
				if err := ensureDir(path.Dir(target)); err != nil {
					return err
				}
				o, g := ownership(info)
				if !ignoreOwnership {
					if uid >= 0 {
						o = uid
					}
					if gid >= 0 {
						g = gid
					}
				}
				symlinks = append(symlinks, symlinkOp{target: linkTarget, dstRel: target, uid: o, gid: g})
			case info.Mode().IsRegular():
				if !ignoreOwnership && (uid >= 0 || gid >= 0) {
					o, g := ownership(info)
					if (uid >= 0 && o != uid) || (gid >= 0 && g != gid) {
						return ErrFallbackCopy
					}
				}
				if err := ensureDir(path.Dir(target)); err != nil {
					return err
				}
				if !shared {
					links = append(links, linkOp{srcPath: fullPath, dstRel: target})
				} else if prev, ok := firstLink(copied, info, target); ok {
					links = append(links, linkOp{srcPath: filepath.Join(upperDir, prev), dstRel: target})
				} else {
					from := path.Join(srcClean, relUnderSrc)
					return enqueue(regCopyJob{from: from, name: target, info: info, opts: CopyOptions{UID: -1, GID: -1}})
				}
			default:
				return ErrFallbackCopy
			}
			return nil
		}

		if !srcInfo.IsDir() {
			if err := visitEntry(srcLayerPath, "", srcInfo); err != nil {
				return err
			}
			continue
		}
		if !shared {
			if err := walkMergedLayers(ctx, srcLayers, srcClean, visitEntry); err != nil {
				return err
			}
			continue
		}
		src, err := Open(srcLayers[0])
		if err != nil {
			return err
		}
		defer src.Close()
		dst, err := Open(upperDir)
		if err != nil {
			return err
		}
		defer dst.Close()
		// The shared-base checks above guarantee a single source layer and
		// a fresh destination. Copy files as we discover them. Links and
		// directory metadata still wait for all regular files to finish.
		err = copyRegularFiles(ctx, src, dst, min(runtime.NumCPU(), 8), func(submit submitCopy) error {
			enqueue = submit
			return filepath.WalkDir(srcLayerPath, func(full string, entry fs.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if err := ctx.Err(); err != nil {
					return err
				}
				info, err := entry.Info()
				if err != nil {
					return err
				}
				if isOverlayWhiteout(info) {
					return nil
				}
				rel := strings.TrimPrefix(full[len(srcLayerPath):], "/")
				return visitEntry(full, rel, info)
			})
		})
		if err != nil {
			return err
		}
	}
	// Execute symlinks.
	for _, sym := range symlinks {
		dstFull := filepath.Join(upperDir, sym.dstRel)
		if err := os.Symlink(sym.target, dstFull); err != nil {
			return err
		}
		if err := os.Lchown(dstFull, sym.uid, sym.gid); err != nil {
			return err
		}
	}

	// Execute hardlinks (in parallel for large trees).
	if len(links) <= 64 || runtime.NumCPU() <= 1 {
		for _, op := range links {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := os.Link(op.srcPath, filepath.Join(upperDir, op.dstRel)); err != nil {
				if errors.Is(err, unix.EXDEV) || errors.Is(err, unix.EMLINK) || errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
					return ErrFallbackCopy
				}
				return err
			}
		}
	} else {
		workers := min(max(runtime.NumCPU(), 2), 8)
		g, gctx := errgroup.WithContext(ctx)
		ch := make(chan linkOp, workers*8)
		for range workers {
			g.Go(func() error {
				for op := range ch {
					if err := os.Link(op.srcPath, filepath.Join(upperDir, op.dstRel)); err != nil {
						if errors.Is(err, unix.EXDEV) || errors.Is(err, unix.EMLINK) || errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
							return ErrFallbackCopy
						}
						return err
					}
				}
				return nil
			})
		}
		g.Go(func() error {
			defer close(ch)
			for _, op := range links {
				select {
				case ch <- op:
				case <-gctx.Done():
					return gctx.Err()
				}
			}
			return nil
		})
		if err := g.Wait(); err != nil {
			return err
		}
	}

	// Restore directory metadata in reverse order.
	for i := len(dirs) - 1; i >= 0; i-- {
		d := dirs[i]
		dstFull := filepath.Join(upperDir, d.dstRel)
		if err := os.Chown(dstFull, d.uid, d.gid); err != nil {
			return err
		}
		if err := os.Chmod(dstFull, d.info.Mode()); err != nil {
			return err
		}
		if err := os.Chtimes(dstFull, d.info.ModTime(), d.info.ModTime()); err != nil {
			return err
		}
	}
	return nil
}

func isOverlayWhiteout(info fs.FileInfo) bool {
	if info.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Rdev == 0
}

func isOverlayOpaqueDir(fullPath string) (bool, error) {
	var buf [8]byte
	n, err := unix.Lgetxattr(fullPath, "user.overlay.opaque", buf[:])
	if errors.Is(err, unix.ENODATA) || errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.ENOENT) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return n == 1 && buf[0] == 'y', nil
}

// layerEntryResult describes the result of walking rel component-by-component
// inside a single overlayfs backing layer without following any symlinks.
type layerEntryResult struct {
	fullPath     string
	info         fs.FileInfo
	found        bool
	whitedOut    bool
	nonDirParent bool
	opaque       bool
}

// inspectInLayer resolves rel inside layer strictly component-by-component
// confined by os.OpenRoot so symlinks in any layer can never be traversed or
// escape into the host filesystem.
func inspectInLayer(layer, rel string) (layerEntryResult, error) {
	clean := strings.TrimPrefix(path.Clean("/"+rel), "/")
	if clean == "" || clean == "." {
		info, err := os.Lstat(layer)
		if err != nil {
			return layerEntryResult{}, err
		}
		if isOverlayWhiteout(info) {
			return layerEntryResult{found: true, whitedOut: true, info: info, opaque: true}, nil
		}
		opaque := false
		if info.IsDir() {
			opaque, err = isOverlayOpaqueDir(layer)
			if err != nil {
				return layerEntryResult{}, err
			}
		}
		return layerEntryResult{fullPath: layer, info: info, found: true, opaque: opaque}, nil
	}

	root, err := os.OpenRoot(layer)
	if err != nil {
		return layerEntryResult{}, err
	}
	defer root.Close()

	parts := strings.Split(clean, "/")
	cur := ""
	ancestorOpaque := false
	for i, part := range parts {
		if cur == "" {
			cur = part
		} else {
			cur += "/" + part
		}
		info, err := root.Lstat(cur)
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
			return layerEntryResult{opaque: ancestorOpaque}, nil
		}
		if err != nil {
			return layerEntryResult{}, err
		}
		isLast := i == len(parts)-1
		if isOverlayWhiteout(info) {
			return layerEntryResult{found: isLast, whitedOut: true, info: info, opaque: true}, nil
		}
		if !isLast {
			if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
				return layerEntryResult{nonDirParent: true, opaque: true}, nil
			}
			opq, err := isOverlayOpaqueDir(filepath.Join(layer, cur))
			if err != nil {
				return layerEntryResult{}, err
			}
			if opq {
				ancestorOpaque = true
			}
			continue
		}
		// Every ancestor 0..i-1 has been verified as a real non-symlink dir inside layer.
		full := filepath.Join(layer, cur)
		opq := ancestorOpaque
		if info.IsDir() {
			dirOpq, err := isOverlayOpaqueDir(full)
			if err != nil {
				return layerEntryResult{}, err
			}
			if dirOpq {
				opq = true
			}
		}
		return layerEntryResult{
			fullPath: full,
			info:     info,
			found:    true,
			opaque:   opq,
		}, nil
	}
	return layerEntryResult{}, nil
}

// DirExistsInLayers checks whether dirPath already exists as a real non-symlink
// directory across top-to-bottom overlayfs layers, respecting whiteouts, opaque
// directories, and non-directory/symlink replacements without traversing symlinks.
func DirExistsInLayers(layers []string, dirPath string) bool {
	clean := strings.TrimPrefix(path.Clean("/"+dirPath), "/")
	if clean == "" || clean == "." {
		return true
	}
	parts := strings.Split(clean, "/")
	cur := ""
	for i, part := range parts {
		if cur == "" {
			cur = part
		} else {
			cur += "/" + part
		}
		_, info, found, err := lookupInLayers(layers, cur)
		if err != nil || !found {
			return false
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return false
		}
		if i == len(parts)-1 {
			return true
		}
	}
	return false
}

func lookupInLayers(layers []string, rel string) (string, fs.FileInfo, bool, error) {
	for _, layer := range layers {
		res, err := inspectInLayer(layer, rel)
		if err != nil {
			return "", nil, false, err
		}
		if res.whitedOut || res.nonDirParent {
			return "", nil, false, nil
		}
		if res.found {
			return res.fullPath, res.info, true, nil
		}
		if res.opaque {
			return "", nil, false, nil
		}
	}
	return "", nil, false, nil
}

func dirHasEntriesInLayers(layers []string, rel string) (bool, error) {
	for _, layer := range layers {
		res, err := inspectInLayer(layer, rel)
		if err != nil {
			return false, err
		}
		if res.whitedOut || res.nonDirParent {
			return false, nil
		}
		if !res.found {
			if res.opaque {
				return false, nil
			}
			continue
		}
		if !res.info.IsDir() {
			return false, nil
		}
		entries, err := os.ReadDir(res.fullPath)
		if err != nil {
			return false, err
		}
		if len(entries) > 0 {
			return true, nil
		}
		if res.opaque {
			return false, nil
		}
	}
	return false, nil
}

func walkMergedLayers(ctx context.Context, layers []string, rootRel string, visit func(fullPath, relUnderSrc string, info fs.FileInfo) error) error {
	var walkDir func(relUnderSrc string, activeLayers []string) error
	walkDir = func(relUnderSrc string, activeLayers []string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		type childRec struct {
			name         string
			fullPath     string
			info         fs.FileInfo
			whitedOut    bool
			childLayers  []string
			opaqueCutoff bool
		}
		children := make(map[string]*childRec)
		var names []string

		for _, layer := range activeLayers {
			dirRel := rootRel
			if relUnderSrc != "" {
				if dirRel == "." {
					dirRel = relUnderSrc
				} else {
					dirRel = path.Join(dirRel, relUnderSrc)
				}
			}
			fullDir := layer
			if dirRel != "." {
				fullDir = filepath.Join(layer, dirRel)
			}
			info, err := os.Lstat(fullDir)
			if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
				continue
			}
			if err != nil {
				return err
			}
			if isOverlayWhiteout(info) || !info.IsDir() {
				break
			}
			entries, err := os.ReadDir(fullDir)
			if err != nil {
				return err
			}
			for _, de := range entries {
				name := de.Name()
				cFull := filepath.Join(fullDir, name)
				cInfo, err := de.Info()
				if err != nil {
					return err
				}
				rec, exists := children[name]
				if !exists {
					rec = &childRec{name: name, fullPath: cFull, info: cInfo}
					if isOverlayWhiteout(cInfo) {
						rec.whitedOut = true
					}
					children[name] = rec
					names = append(names, name)
				}
				if !rec.whitedOut && rec.info.IsDir() && !rec.opaqueCutoff {
					if isOverlayWhiteout(cInfo) || !cInfo.IsDir() {
						rec.opaqueCutoff = true
					} else {
						rec.childLayers = append(rec.childLayers, layer)
						opaque, err := isOverlayOpaqueDir(cFull)
						if err != nil {
							return err
						}
						if opaque {
							rec.opaqueCutoff = true
						}
					}
				}
			}
			opaque, err := isOverlayOpaqueDir(fullDir)
			if err != nil {
				return err
			}
			if opaque {
				break
			}
		}

		slices.Sort(names)
		for _, name := range names {
			rec := children[name]
			if rec.whitedOut {
				continue
			}
			childRel := name
			if relUnderSrc != "" {
				childRel = relUnderSrc + "/" + name
			}
			if err := visit(rec.fullPath, childRel, rec.info); err != nil {
				return err
			}
			if rec.info.IsDir() {
				if err := walkDir(childRel, rec.childLayers); err != nil {
					return err
				}
			}
		}
		return nil
	}

	// Visit root dir itself first (preserving directory metadata on destination).
	topPath, topInfo, found, err := lookupInLayers(layers, rootRel)
	if err != nil {
		return err
	}
	if !found {
		return ErrFallbackCopy
	}
	if err := visit(topPath, "", topInfo); err != nil {
		return err
	}
	// Filter active layers for rootRel down to any whiteout, non-dir, symlink
	// ancestor, or opaque cutoff without ever following symlinks.
	var rootLayers []string
	for _, layer := range layers {
		res, err := inspectInLayer(layer, rootRel)
		if err != nil {
			return err
		}
		if res.whitedOut || res.nonDirParent {
			break
		}
		if !res.found {
			if res.opaque {
				break
			}
			continue
		}
		if !res.info.IsDir() {
			break
		}
		rootLayers = append(rootLayers, layer)
		if res.opaque {
			break
		}
	}
	return walkDir("", rootLayers)
}

func selectSources(ctx context.Context, f *FS, sources Sources, ignore *patternmatcher.PatternMatcher, stage bool) ([]selection, error) {
	if len(sources.Paths) == 0 {
		return nil, errors.New("no sources to copy")
	}
	var exclude *patternmatcher.PatternMatcher
	if len(sources.Exclude) > 0 {
		var err error
		if exclude, err = patternmatcher.New(sources.Exclude); err != nil {
			return nil, fmt.Errorf("--exclude: %w", err)
		}
	}
	var selected []selection
	for _, source := range sources.Paths {
		if _, err := archivePath(strings.TrimPrefix(source, "/")); err != nil {
			return nil, err
		}
		root, below := source, ""
		if sources.Parents {
			var pivot bool
			if root, below, pivot = strings.Cut(source, "/./"); !pivot {
				root, below = "", source
			}
			below = strings.TrimPrefix(path.Clean("/"+below), "/")
		}
		// Like BuildKit, only a path without wildcards has to exist.
		optional := strings.ContainsAny(source, GlobCharacters)
		matches, err := ExpandGlob(f, path.Clean(strings.TrimPrefix(root, "/")))
		if err != nil {
			return nil, err
		}
		if len(matches) == 0 && !optional {
			return nil, fmt.Errorf("source %q does not exist", source)
		}
		found := false
		for _, match := range matches {
			resolved, err := f.Resolve(match, false)
			if err != nil {
				return nil, err
			}
			info, err := f.Root.Lstat(resolved)
			if err != nil {
				return nil, fmt.Errorf("read source %q: %w", match, err)
			}
			if info.Mode()&os.ModeSymlink != 0 {
				if ignore != nil {
					excluded, err := ignore.MatchesOrParentMatches(resolved)
					if err != nil {
						return nil, err
					}
					if excluded {
						continue
					}
				}
				// Resolve keeps absolute and parent-relative targets inside the source root.
				if resolved, err = f.Resolve(resolved, true); err != nil {
					return nil, err
				}
				if info, err = f.Root.Lstat(resolved); err != nil {
					return nil, fmt.Errorf("read source %q: %w", match, err)
				}
			}
			walk := sourceWalk{ctx: ctx, f: f, root: resolved, stage: stage, ignore: ignore, exclude: exclude}
			if below == "" {
				err = walk.visit(resolved, info)
			} else {
				err = walk.visitBelow(below)
			}
			if err != nil {
				return nil, err
			}
			if len(walk.entries) > 0 {
				selected = append(selected, selection{match, resolved, info, walk.entries})
			}
			found = found || walk.found
		}
		if !found && !optional {
			return nil, fmt.Errorf("source %q does not exist or .dockerignore excludes it", source)
		}
	}
	return selected, nil
}

// ExpandGlob returns what the path of a COPY source matches. It follows links to directories.
func ExpandGlob(f *FS, pattern string) ([]string, error) {
	if !strings.ContainsAny(pattern, GlobCharacters) {
		return []string{pattern}, nil
	}
	parts := strings.Split(pattern, "/")
	candidates := []string{"."}
	for _, part := range parts {
		var next []string
		for _, parent := range candidates {
			resolved, err := f.Resolve(parent, true)
			if err != nil {
				return nil, err
			}
			info, err := f.Root.Lstat(resolved)
			if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) || err == nil && !info.IsDir() {
				continue
			}
			if err != nil {
				return nil, err
			}
			dir, err := f.Root.Open(resolved)
			if err != nil {
				return nil, err
			}
			children, readErr := dir.ReadDir(-1)
			if err := errors.Join(readErr, dir.Close()); err != nil {
				return nil, err
			}
			for _, child := range children {
				match, err := path.Match(part, child.Name())
				if err != nil {
					return nil, err
				}
				if match {
					next = append(next, path.Join(parent, child.Name()))
				}
			}
		}
		candidates = next
	}
	slices.Sort(candidates)
	return candidates, nil
}

// sourceWalk collects the entries of one COPY source.
type sourceWalk struct {
	ctx             context.Context
	f               *FS
	root            string
	stage           bool                           // Not the build context.
	ignore          *patternmatcher.PatternMatcher // Paths in the build context.
	exclude, within *patternmatcher.PatternMatcher // Paths below root.
	entries         []entry
	above           []entry // Directories around the current one that are not selected.
	found           bool    // .dockerignore leaves something, even if exclude does not.
}

// visitBelow collects what a --parents pattern matches, with the directories above it.
func (w *sourceWalk) visitBelow(pattern string) error {
	var err error
	if w.within, err = patternmatcher.New([]string{pattern}); err != nil {
		return fmt.Errorf("--parents: %w", err)
	}
	// Only the tree below the directories spelled out in the pattern can match.
	// Like BuildKit, this does not follow links.
	start := w.root
	info, err := w.f.Root.Lstat(start)
	if err != nil {
		return err
	}
	for part := range strings.SplitSeq(pattern, "/") {
		if strings.ContainsAny(part, GlobCharacters) {
			break
		}
		if !info.IsDir() {
			return nil
		}
		if start != w.root {
			w.above = append(w.above, entry{name: start, info: info, parent: true})
		}
		start = path.Join(start, part)
		if info, err = w.f.Root.Lstat(start); errors.Is(err, fs.ErrNotExist) {
			return nil
		} else if err != nil {
			return err
		}
	}
	return w.visit(start, info)
}

func (w *sourceWalk) visit(name string, info fs.FileInfo) error {
	if err := w.ctx.Err(); err != nil {
		return err
	}
	if w.stage && isSocket(info.Mode()) {
		return nil
	}
	matches := func(matcher *patternmatcher.PatternMatcher, name string) (bool, error) {
		if matcher == nil || name == "" || name == "." {
			return false, nil
		}
		return matcher.MatchesOrParentMatches(name)
	}
	below := name
	if w.root != "." {
		below = strings.TrimPrefix(strings.TrimPrefix(name, w.root), "/")
	}
	ignored, err := matches(w.ignore, name)
	if err != nil {
		return err
	}
	excluded, err := matches(w.exclude, below)
	if err != nil {
		return err
	}
	w.found = w.found || !ignored
	included := w.within == nil
	if !included {
		if included, err = matches(w.within, below); err != nil {
			return err
		}
	}
	selected := included && !ignored && !excluded
	if selected {
		w.entries = append(append(w.entries, w.above...), entry{name: name, info: info})
		w.above = w.above[:0]
	}
	if !info.IsDir() || (ignored && !w.ignore.Exclusions()) || (excluded && !w.exclude.Exclusions()) {
		return nil
	}
	if !selected && name != w.root {
		depth := len(w.above)
		w.above = append(w.above, entry{name: name, info: info, parent: true})
		defer func() { w.above = w.above[:min(depth, len(w.above))] }()
	}
	dir, err := w.f.Root.Open(name)
	if err != nil {
		return err
	}
	children, readErr := dir.ReadDir(-1)
	if err := errors.Join(readErr, dir.Close()); err != nil {
		return err
	}
	slices.SortFunc(children, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	for _, child := range children {
		childInfo, err := child.Info()
		if err != nil {
			return err
		}
		childName := child.Name()
		if name != "." {
			childName = name + "/" + childName
		}
		if err := w.visit(childName, childInfo); err != nil {
			return err
		}
	}
	return nil
}

type fileIdentity struct{ device, inode uint64 }

// firstLink records the first destination of a multiply linked file so its
// other names can link to that copy rather than the source inode.
func firstLink(seen map[fileIdentity]string, info fs.FileInfo, dest string) (string, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Nlink < 2 {
		return "", false
	}
	key := fileIdentity{uint64(st.Dev), st.Ino}
	first, found := seen[key]
	if !found {
		seen[key] = dest
	}
	return first, found
}

func copyMetadata(dest *FS, name string, info fs.FileInfo, opts CopyOptions) error {
	owner, group := opts.owner(info)
	if err := dest.Root.Chown(name, owner, group); err != nil {
		return err
	}
	if err := dest.Root.Chmod(name, opts.mode(info)); err != nil {
		return err
	}
	return dest.Root.Chtimes(name, info.ModTime(), info.ModTime())
}

func ownership(info fs.FileInfo) (int, int) {
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		return int(stat.Uid), int(stat.Gid)
	}
	return os.Getuid(), os.Getgid()
}

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r *contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}
