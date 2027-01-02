package main

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Visorian/bomscan/engine/internal/kernel"
)

// socketStep is the program of a RUN. It installs a package with a socket beside it,
// which it leaves behind unless it runs as "removed".
func socketStep(name string) error {
	const directory = "/app/node_modules/socket"
	if err := errors.Join(
		os.MkdirAll(directory, 0o755),
		os.WriteFile(filepath.Join(directory, "package.json"), []byte(`{"name":"socket","version":"1.0.0"}`), 0o644),
	); err != nil {
		return err
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(directory, "agent"), Net: "unix"})
	if err != nil {
		return err
	}
	listener.SetUnlinkOnClose(name == "removed")
	return listener.Close()
}

func TestSocketsStayOutOfStages(t *testing.T) {
	w := newRestrictedWorkers(t)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	step, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	for _, layers := range []kernel.Layers{kernel.LayersOverlay, kernel.LayersCopy} {
		for _, tc := range []struct{ name, after string }{
			{"RUN", ""},
			{"COPY --from", "FROM scratch\nCOPY --from=build /app /app\n"},
			{"COPY --from with a shared base", "FROM base\nCOPY --from=build /app /app\n"},
			{"COPY --from with an exclusion", "FROM scratch\nCOPY --from=build --exclude=missing /app /app\n"},
		} {
			t.Run(string(layers)+"/"+tc.name, func(t *testing.T) {
				build := func(name string) isolatedBuild {
					t.Helper()
					dir := t.TempDir()
					dockerfile := "FROM scratch AS base\nCOPY step /step\n" +
						"FROM base AS build\nRUN [\"/step\", \"__socket\", \"" + name + "\"]\n" + tc.after
					if err := errors.Join(
						os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte(dockerfile), 0o644),
						os.WriteFile(filepath.Join(dir, "step"), step, 0o755),
					); err != nil {
						t.Fatal(err)
					}
					b := w.buildContext(t, w.restricted, dir, "--id-map", "single", "--run-network", "none", "--layers", string(layers))
					b.succeeded(t, kernel.MapSingle, kernel.NetworkNone)
					return b
				}
				left, removed := build("left"), build("removed")
				if left.receipt.FilesystemDigest != removed.receipt.FilesystemDigest {
					t.Errorf("digest %s, but %s without the socket", left.receipt.FilesystemDigest, removed.receipt.FilesystemDigest)
				}
				if want := "pkg:npm/socket@1.0.0"; !slices.Contains(left.purls, want) {
					t.Errorf("packages %v lack %s", left.purls, want)
				}
			})
		}
	}
}
