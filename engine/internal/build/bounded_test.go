package build

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Visorian/bomscan/engine/internal/errcode"
	"github.com/Visorian/bomscan/engine/internal/kernel"
	v1 "github.com/google/go-containerregistry/pkg/v1"
)

func TestBoundedBuildsRejectUnsupportedInputsFirst(t *testing.T) {
	var requests atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()
	prepare := func(dockerfile string, bounded bool) error {
		t.Helper()
		directory := t.TempDir()
		file := filepath.Join(directory, "Dockerfile")
		if err := os.WriteFile(file, []byte(dockerfile), 0o644); err != nil {
			t.Fatal(err)
		}
		// The warm check comes first in a build and needs no namespaces.
		_, err := prepareInternal(t.Context(), Options{
			Context: directory, Dockerfile: file, Cache: t.TempDir(), Artifacts: t.TempDir(), Log: io.Discard, StageConcurrency: 1,
			Platform: v1.Platform{OS: "linux", Architecture: runtime.GOARCH}, PrecheckedBases: new(BaseSelections),
			IDMap: kernel.MapSingle, RunNetwork: kernel.NetworkNone, Layers: kernel.LayersCopy, Bounded: bounded,
		}, true)
		return err
	}
	image := strings.TrimPrefix(server.URL, "http://") + "/image:1"
	for _, dockerfile := range []string{
		"FROM " + image + "\n",
		"ARG BASE=" + image + "\nFROM $BASE\n",
		"FROM scratch\nCOPY --from=" + image + " /file /file\n",
		"FROM scratch\nRUN --mount=type=bind,from=" + image + ",target=/files [\"/files/run\"]\n",
		"FROM scratch\nADD " + server.URL + "/file /file\n",
		"FROM scratch AS parent\nONBUILD ADD " + server.URL + "/file /file\nFROM parent\n",
		"FROM scratch\nRUN --mount=type=secret,id=token [\"/run\"]\n",
		"FROM scratch\nRUN --mount=type=ssh [\"/run\"]\n",
		"FROM scratch\nRUN --mount=type=tmpfs,target=/files,size=1m [\"/run\"]\n",
	} {
		if err := prepare(dockerfile, true); errcode.Of(err) != errcode.BoundedUnsupported {
			t.Errorf("%q: %v, want a rejection", dockerfile, err)
		}
	}
	if count := requests.Load(); count != 0 {
		t.Errorf("a bounded build sent %d requests", count)
	}
	// Stages that the target does not need are never built.
	if err := prepare("FROM "+image+" AS unused\nFROM scratch\n", true); err == nil || errcode.Of(err) != "" {
		t.Errorf("unused stage: %v, want a cache miss", err)
	}
	if err := prepare("FROM "+image+"\n", false); err == nil || requests.Load() == 0 {
		t.Errorf("control: %v after %d requests, want one to the registry", err, requests.Load())
	}
}
