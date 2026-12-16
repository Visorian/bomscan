package build

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

const stackDigestSchema = "bomscan-stack-digest-v1"

func newCommitID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate snapshot commit id: %w", err)
	}
	return hex.EncodeToString(raw[:]), nil
}

type snapshotStateID struct {
	CommitID string `json:"CommitID"`
}

// computeStackKey hashes the engine executable identity together with the
// committed final and reachable non-final stage layer stacks. Every snapshot
// layer contributes its random CommitID (distinguishing replacement snapshots
// committed under the same instruction key) and filesystem stat identity.
// Returns "" if any layer cannot be verified as a committed cache entry.
func computeStackKey(cacheRoot, engineSHA256 string, finalLayers []string, stageLayers [][]string) string {
	if cacheRoot == "" || engineSHA256 == "" {
		return ""
	}
	cleanCache := filepath.Clean(cacheRoot)
	snapshotsRoot := filepath.Join(cleanCache, "snapshots")
	basesRoot := filepath.Join(cleanCache, "bases")

	h := sha256.New()
	fmt.Fprintf(h, "%s\n%s\n", stackDigestSchema, engineSHA256)

	writeLayers := func(label string, layers []string) bool {
		fmt.Fprintf(h, "%s %d\n", label, len(layers))
		for _, layer := range layers {
			cleanLayer := filepath.Clean(layer)
			info, err := os.Lstat(cleanLayer)
			if err != nil || !info.IsDir() {
				return false
			}
			st, ok := info.Sys().(*syscall.Stat_t)
			if !ok {
				return false
			}
			if filepath.Base(cleanLayer) == "upper" && filepath.Dir(filepath.Dir(cleanLayer)) == snapshotsRoot {
				snapDir := filepath.Dir(cleanLayer)
				statePath := filepath.Join(snapDir, "state.json")
				stateInfo, err := os.Lstat(statePath)
				if err != nil || !stateInfo.Mode().IsRegular() {
					return false
				}
				stateSt, ok := stateInfo.Sys().(*syscall.Stat_t)
				if !ok {
					return false
				}
				raw, err := os.ReadFile(statePath)
				if err != nil {
					return false
				}
				var id snapshotStateID
				if json.Unmarshal(raw, &id) != nil || id.CommitID == "" {
					return false
				}
				fmt.Fprintf(h, "snap %s %s %d:%d:%d.%d:%d.%d %d:%d:%d:%d.%d:%d.%d\n",
					filepath.Base(snapDir), id.CommitID,
					st.Dev, st.Ino, st.Mtim.Sec, st.Mtim.Nsec, st.Ctim.Sec, st.Ctim.Nsec,
					stateSt.Dev, stateSt.Ino, stateSt.Size,
					stateSt.Mtim.Sec, stateSt.Mtim.Nsec, stateSt.Ctim.Sec, stateSt.Ctim.Nsec,
				)
				continue
			}
			if filepath.Base(cleanLayer) == "root" && filepath.Dir(filepath.Dir(cleanLayer)) == basesRoot {
				baseDir := filepath.Dir(cleanLayer)
				readyInfo, err := os.Lstat(filepath.Join(baseDir, "ready"))
				if err != nil || !readyInfo.Mode().IsRegular() {
					return false
				}
				readySt, ok := readyInfo.Sys().(*syscall.Stat_t)
				if !ok {
					return false
				}
				fmt.Fprintf(h, "base %s %d:%d:%d.%d:%d.%d %d:%d:%d.%d:%d.%d\n",
					filepath.Base(baseDir),
					st.Dev, st.Ino, st.Mtim.Sec, st.Mtim.Nsec, st.Ctim.Sec, st.Ctim.Nsec,
					readySt.Dev, readySt.Ino, readySt.Mtim.Sec, readySt.Mtim.Nsec, readySt.Ctim.Sec, readySt.Ctim.Nsec,
				)
				continue
			}
			return false
		}
		return true
	}

	if !writeLayers("final", finalLayers) {
		return ""
	}
	fmt.Fprintf(h, "stages %d\n", len(stageLayers))
	for i, layers := range stageLayers {
		if !writeLayers(fmt.Sprintf("stage-%d", i), layers) {
			return ""
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

// layerCatalogKeys returns stable per-layer cache keys for committed cache
// layers (base-<key> or snap-<key>-<commitID>) so the native layer-native
// cataloger can skip re-scanning unchanged base and intermediate layers.
func layerCatalogKeys(cacheRoot string, layers []string) []string {
	cleanCache := filepath.Clean(cacheRoot)
	snapshotsRoot := filepath.Join(cleanCache, "snapshots")
	basesRoot := filepath.Join(cleanCache, "bases")
	keys := make([]string, len(layers))
	for i, layer := range layers {
		cleanLayer := filepath.Clean(layer)
		if filepath.Base(cleanLayer) == "upper" && filepath.Dir(filepath.Dir(cleanLayer)) == snapshotsRoot {
			snapDir := filepath.Dir(cleanLayer)
			raw, err := os.ReadFile(filepath.Join(snapDir, "state.json"))
			if err == nil {
				var id snapshotStateID
				if json.Unmarshal(raw, &id) == nil && id.CommitID != "" {
					keys[i] = "snap-" + filepath.Base(snapDir) + "-" + id.CommitID
				}
			}
			continue
		}
		if filepath.Base(cleanLayer) == "root" && filepath.Dir(filepath.Dir(cleanLayer)) == basesRoot {
			baseDir := filepath.Dir(cleanLayer)
			keys[i] = "base-" + filepath.Base(baseDir)
		}
	}
	return keys
}
