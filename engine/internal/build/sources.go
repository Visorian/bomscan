package build

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/moby/buildkit/frontend/dockerfile/instructions"
	"github.com/moby/buildkit/frontend/dockerfile/parser"

	"github.com/Visorian/bomscan/engine/internal/cachefs"
	"github.com/Visorian/bomscan/engine/internal/errcode"
	"github.com/Visorian/bomscan/engine/internal/kernel"
	"github.com/Visorian/bomscan/engine/internal/recipe"
	"github.com/Visorian/bomscan/engine/internal/rootfs"
)

// copySources is what COPY and ADD have in common once their arguments are expanded.
type copySources struct {
	rootfs.Sources // From the build context or a stage.
	SourceContents []instructions.SourceContent
	DestPath       string
	From           string
	Chown, Chmod   string
	Link           bool

	remote       []remoteSource
	checksum     *v1.Hash
	unpackLocal  bool
	unpackRemote bool
}

type remoteSource struct{ url, name string }

func newCopySources(command instructions.Command) (*copySources, error) {
	if c, ok := command.(*instructions.CopyCommand); ok {
		return &copySources{
			Sources:        rootfs.Sources{Paths: c.SourcePaths, Exclude: c.ExcludePatterns, Parents: c.Parents},
			SourceContents: c.SourceContents, DestPath: c.DestPath, From: c.From, Chown: c.Chown, Chmod: c.Chmod, Link: c.Link,
		}, nil
	}
	add := command.(*instructions.AddCommand)
	c := &copySources{
		Sources:        rootfs.Sources{Exclude: add.ExcludePatterns},
		SourceContents: add.SourceContents, DestPath: add.DestPath, Chown: add.Chown, Chmod: add.Chmod, Link: add.Link,
		unpackLocal: add.Unpack == nil || *add.Unpack, unpackRemote: add.Unpack != nil && *add.Unpack,
	}
	for _, source := range add.SourcePaths {
		remote, err := recipe.RemoteSource(source)
		if err != nil {
			return nil, err
		}
		if !remote {
			c.Paths = append(c.Paths, source)
			continue
		}
		u, err := url.Parse(source)
		if err != nil {
			return nil, errors.New("ADD source is not a valid URL") // The error repeats the URL.
		}
		name := path.Base(u.Path)
		if name == "." || name == "/" {
			name = "__unnamed__"
		}
		c.remote = append(c.remote, remoteSource{source, name})
	}
	if add.Checksum != "" {
		if len(add.SourcePaths) != 1 || len(c.remote) != 1 {
			return nil, errors.New("--checksum requires a single URL")
		}
		checksum, err := v1.NewHash(add.Checksum)
		if err != nil {
			return nil, fmt.Errorf("--checksum: %w", err)
		}
		c.checksum = &checksum
	}
	return c, nil
}

func boundedUnsupported(format string, args ...any) error {
	return &errcode.Error{Code: errcode.BoundedUnsupported, Err: fmt.Errorf(format, args...)}
}

var errBoundedDownload = boundedUnsupported("--bounded cannot download an ADD source, so copy it from the build context")

// checkBoundedMounts is called before the build and again once variables are expanded.
func checkBoundedMounts(command *instructions.RunCommand) error {
	for _, m := range instructions.GetMounts(command) {
		switch {
		case m.Type == instructions.MountTypeSecret || m.Type == instructions.MountTypeSSH:
			return boundedUnsupported("--bounded has no %s mounts", m.Type)
		case m.SizeLimit > 0:
			return boundedUnsupported("--bounded cannot limit the tmpfs at %s to its own size", m.Target)
		}
	}
	return nil
}

// checkBounded fails if a stage of plan needs an image, a download or a mount that a bounded build
// lacks. ADD sources and mounts that use variables are checked at their instruction.
func checkBounded(r *recipe.Recipe, plan *recipe.StagePlan) error {
	for _, index := range plan.Order {
		stage := r.Stages[index]
		if _, found := r.BaseStage(index); !found && stage.BaseName != "scratch" {
			return boundedUnsupported("--bounded cannot use the image %q, only scratch and stages based on it", stage.BaseName)
		}
		for _, command := range stage.Commands {
			var err error
			switch command := command.(type) {
			case *instructions.AddCommand:
				for _, source := range command.SourcePaths {
					if remote, _ := recipe.RemoteSource(source); remote {
						err = errBoundedDownload
					}
				}
			case *instructions.RunCommand:
				err = checkBoundedMounts(command)
			}
			if err != nil {
				return fmt.Errorf("stage %s line %d %s: %w", stageName(stage, index), command.Location()[0].Start.Line, command.Name(), err)
			}
		}
	}
	return nil
}

// stageCopy is what a COPY --from takes from a stage.
type stageCopy struct {
	stage   int
	sources rootfs.Sources
	// inputs is the snapshot key input of the COPY without the identity of the stage.
	inputs string
}

// copyRecord names a snapshot of a COPY --from and the layers of the stage it was
// made from. SourceKeys and CommitID tell whether both are still the same.
type copyRecord struct {
	Key, CommitID string
	Source        []string
	SourceKeys    []string
}

// copyFiles prepares a COPY or ADD. It returns the inputs for the snapshot key and
// how to write the files to a mounted root or, with direct, to an unmounted layer.
// In single mode, writing counts the archive entries it gives to root in remapped.
func (e *engine) copyFiles(ctx context.Context, s state, command instructions.Command, trailingCopy, allowHardlinkCopy bool, remapped *atomic.Int64) (key string, from *stageCopy, mutate, direct func(string) error, err error) {
	c, err := newCopySources(command)
	if err != nil {
		return "", nil, nil, nil, err
	}
	if e.options.Bounded && len(c.remote) > 0 {
		return "", nil, nil, nil, errBoundedDownload
	}
	mode, err := recipe.CopyMode(c.Chmod)
	if err != nil {
		return "", nil, nil, nil, err
	}
	key = "\n" + copyMarker
	if len(c.SourceContents) > 0 {
		key += fmt.Sprintf("\n%#v", c.SourceContents)
	}
	fromStage := -1
	var planned *rootfs.CopyPlan
	uid, gid := 0, 0
	if c.From != "" {
		index, _ := e.recipe.StageIndex(c.From)
		fromStage = index
		if len(c.Paths) > 0 {
			from = &stageCopy{stage: index, sources: c.Sources, inputs: key}
		}
		key += "\n" + e.states[index].Key
		if cid := e.states[index].CommitID; cid != "" {
			key += "\nfrom-commit:" + cid
		}
		uid, gid = -1, -1
	} else if len(c.Paths) > 0 {
		planned, err = e.context.Plan(ctx, c.Sources)
		if err != nil {
			return "", nil, nil, nil, err
		}
		key += "\n" + planned.Digest
	}
	// Single mode rejects other owners, so a trailing COPY has to resolve them too.
	ignoreOwnership := !e.options.Strict && trailingCopy && e.options.IDMap != kernel.MapSingle
	if c.Chown != "" {
		if err := recipe.ValidateCopyOwner(c.Chown, c.Link); err != nil {
			return "", nil, nil, nil, err
		}
		var marker string
		if ignoreOwnership {
			marker = "\n" + copyTrailingNoChownMarker
		} else if !strings.Contains(c.Chown, ":") {
			marker = "\n" + copyChownMarker
		}
		key += marker
		if from != nil {
			from.inputs += marker
		}
	}
	dest := imagePath(s.Config.WorkingDir, c.DestPath)
	if strings.HasSuffix(c.DestPath, "/") || c.DestPath == "." || c.DestPath == "./" {
		dest += "/"
	}
	// BuildKit's dispatchCopy merges a fresh layer for --link, ignoring
	// prior destination symlinks. With --chmod it uses the current
	// filesystem instead, even when --link is also present.
	linked := c.Link && mode == nil
	if fromStage >= 0 && allowHardlinkCopy && !linked && mode == nil && len(c.Exclude) == 0 && !c.Parents && len(c.SourceContents) == 0 {
		srcLayers := slices.Clone(e.states[fromStage].Layers)
		dstLayers := slices.Clone(s.Layers)
		direct = func(upperDir string) error {
			linkUID, linkGID := uid, gid
			if !ignoreOwnership && c.Chown != "" {
				if !strings.Contains(c.Chown, ":") && strings.Trim(c.Chown, "0123456789") == "" {
					linkUID, err = strconv.Atoi(c.Chown)
					linkGID = linkUID
					if err := errors.Join(err, e.checkMapped(c.Chown, linkUID, linkGID)); err != nil {
						return err
					}
				} else {
					// Symbolic --chown when ownership matters falls back to mounted Copy.
					return rootfs.ErrFallbackCopy
				}
			}
			return rootfs.CopyFromLayers(ctx, srcLayers, dstLayers, upperDir, c.Paths, dest, linkUID, linkGID, ignoreOwnership)
		}
	}
	mutate = func(root string) error {
		if !ignoreOwnership && c.Chown != "" {
			if !strings.Contains(c.Chown, ":") && strings.Trim(c.Chown, "0123456789") == "" {
				uid, err = strconv.Atoi(c.Chown)
				gid = uid
				err = errors.Join(err, e.checkMapped(c.Chown, uid, gid))
			} else {
				uid, gid, err = e.userIDs(root, c.Chown)
			}
			if err != nil {
				return fmt.Errorf("resolve %s --chown %q: %w", command.Name(), c.Chown, err)
			}
		}
		opts := rootfs.CopyOptions{UID: uid, GID: gid, Mode: mode, Link: linked, Unpack: c.unpackLocal, Chown: c.Chown != ""}
		if e.options.IDMap == kernel.MapSingle {
			opts.Remapped = remapped
		}
		if planned != nil {
			if err := planned.Copy(ctx, root, dest, opts); err != nil {
				return err
			}
		} else if len(c.Paths) > 0 {
			source, err := e.stageRoot(fromStage)
			if err != nil {
				return err
			}
			if err := rootfs.Copy(ctx, source, root, c.Sources, dest, opts, nil); err != nil {
				return err
			}
		}
		copyFile := func(name string, write func(string) error) error {
			directory, err := os.MkdirTemp(e.workspace, "source-")
			if err != nil {
				return err
			}
			defer os.RemoveAll(directory)
			if err := write(filepath.Join(directory, filepath.Base(name))); err != nil {
				return err
			}
			return rootfs.Copy(ctx, directory, root, rootfs.Sources{Paths: []string{rootfs.Literal(filepath.Base(name))}}, dest, opts, nil)
		}
		opts.Unpack = c.unpackRemote
		for _, source := range c.remote {
			if err := copyFile(source.name, func(file string) error { return download(ctx, source.url, c.checksum, file) }); err != nil {
				return err
			}
		}
		opts.Unpack = false
		for _, source := range c.SourceContents {
			if err := copyFile(source.Path, func(file string) error { return writeFile(file, source.Data, 0644) }); err != nil {
				return err
			}
		}
		return nil
	}
	if linked {
		direct = mutate
	}
	return key, from, mutate, direct, nil
}

func (e *engine) copyRecordFile(inputs string) string {
	return filepath.Join(e.options.Cache, "copies", inputs)
}

// sameLayers reports whether committed layers still have these layerCatalogKeys.
func sameLayers(cache string, layers, keys []string) bool {
	return !slices.Contains(keys, "") && slices.Equal(layerCatalogKeys(cache, layers), keys)
}

// recordCopy remembers the files that result was copied from, for reuseCopy.
func (e *engine) recordCopy(inputs string, from *stageCopy, result state) error {
	keys, ok := e.stageUnchanged(from.stage)
	if !ok {
		return nil
	}
	data, err := json.Marshal(copyRecord{Key: result.Key, CommitID: result.CommitID, Source: e.states[from.stage].Layers, SourceKeys: keys})
	if err != nil {
		return err
	}
	file := e.copyRecordFile(inputs)
	if err := os.MkdirAll(filepath.Dir(file), 0755); err != nil {
		return err
	}
	return cachefs.WriteFile(file, data, 0644)
}

// reuseCopy returns the last result of a COPY --from with the same inputs, if its
// stage held the same files. An error only costs the reuse, since the COPY then runs
// and reports what is wrong with its own files.
func (e *engine) reuseCopy(ctx context.Context, inputs string, from *stageCopy) (_ state, ok bool, err error) {
	// The COPY that may follow does not have to mount the stage.
	if _, ok := e.stageUnchanged(from.stage); !ok {
		return state{}, false, nil
	}
	data, err := os.ReadFile(e.copyRecordFile(inputs))
	if err != nil {
		return state{}, false, nil
	}
	var record copyRecord
	if json.Unmarshal(data, &record) != nil {
		return state{}, false, nil
	}
	if !sameLayers(e.options.Cache, record.Source, record.SourceKeys) {
		return state{}, false, nil
	}
	current, err := e.stageRoot(from.stage)
	if err != nil {
		return state{}, false, nil
	}
	previous, err := e.mount(ctx, state{Layers: record.Source}, "")
	if err != nil {
		return state{}, false, nil
	}
	defer func() { err = errors.Join(err, unmount(previous)) }()
	same, err := rootfs.SameSources(ctx, previous, current, from.sources)
	_, unchanged := e.stageUnchanged(from.stage)
	if err != nil || !same || !unchanged || !sameLayers(e.options.Cache, record.Source, record.SourceKeys) {
		return state{}, false, ctx.Err()
	}
	// Another build can replace any of these entries during the comparison.
	result, err := e.readSnapshot(record.Key)
	return result, err == nil && result.CommitID != "" && result.CommitID == record.CommitID, ctx.Err()
}

// writeFile sets the mode regardless of the umask.
func writeFile(name, data string, mode os.FileMode) error {
	if err := os.WriteFile(name, []byte(data), mode); err != nil {
		return err
	}
	return os.Chmod(name, mode)
}

func download(ctx context.Context, source string, checksum *v1.Hash, file string) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil {
		return err
	}
	// The user name and the query can hold credentials.
	name := request.URL.Host + request.URL.Path
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		if urlErr, ok := errors.AsType[*url.Error](err); ok {
			err = urlErr.Err
		}
		return fmt.Errorf("download %s: %w", name, err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("download %s: %s", name, response.Status)
	}
	out, err := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	hash := sha256.New()
	_, copyErr := io.Copy(io.MultiWriter(out, hash), response.Body)
	if err := errors.Join(copyErr, out.Close()); err != nil {
		return fmt.Errorf("download %s: %w", name, err)
	}
	if digest := hex.EncodeToString(hash.Sum(nil)); checksum != nil && digest != checksum.Hex {
		return fmt.Errorf("download %s: the checksum is sha256:%s, not %s", name, digest, checksum)
	}
	return nil
}

// scriptMount is where BuildKit puts a heredoc that starts with "#!".
const scriptMount = "/dev/pipes"

// heredocCommand turns the heredocs of a RUN into its command line. A script with
// an interpreter line becomes a file to run instead.
func heredocCommand(command *instructions.RunCommand) (instructions.ShellDependantCmdLine, *instructions.ShellInlineFile, error) {
	line := command.ShellDependantCmdLine
	if len(line.Files) == 0 {
		return line, nil, nil
	}
	if len(line.CmdLine) != 1 || !line.PrependShell {
		return line, nil, errors.New("RUN cannot combine a heredoc with JSON form")
	}
	heredoc, err := parser.ParseHeredoc(line.CmdLine[0])
	if err != nil {
		return line, nil, err
	}
	if heredoc == nil {
		// The shell reads heredocs that are only part of the command.
		var text strings.Builder
		text.WriteString(line.CmdLine[0])
		for _, file := range line.Files {
			text.WriteString("\n" + file.Data + file.Name)
		}
		line.CmdLine = []string{text.String()}
		return line, nil, nil
	}
	script := line.Files[0]
	if script.Chomp {
		script.Data = parser.ChompHeredocContent(script.Data)
	}
	if strings.HasPrefix(script.Data, "#!") {
		line.CmdLine = []string{path.Join(scriptMount, path.Base(script.Name))}
		return line, &script, nil
	}
	line.CmdLine = []string{script.Data}
	return line, nil, nil
}
