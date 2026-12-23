package oci

import (
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"

	"github.com/Visorian/bomscan/engine/internal/sboms"
	v1 "github.com/google/go-containerregistry/pkg/v1"
)

// The image-sbom action greps the engine's stderr for this message to retry a
// single-manifest image of another architecture with its own platform. Its own
// test runs a stub engine, so this test runs the action's patterns through
// grep -E against the line the engine prints.
func TestPlatformMismatchMessageMatchesTheImageSBOMAction(t *testing.T) {
	script, err := os.ReadFile("../../../actions/image-sbom/image-sbom.sh")
	if err != nil {
		t.Fatal(err)
	}
	patterns := regexp.MustCompile(`grep -([qo])E '(image platform [^']*)'`).FindAllStringSubmatch(string(script), -1)
	if len(patterns) != 2 || patterns[0][1] != "q" || patterns[1][1] != "o" {
		t.Fatalf("image-sbom.sh no longer detects and extracts the platform with grep -qE and grep -oE: %q", patterns)
	}
	requested := v1.Platform{OS: "linux", Architecture: "amd64"}
	for _, tc := range []struct {
		config   v1.ConfigFile
		platform string
	}{
		{config: v1.ConfigFile{OS: "linux", Architecture: "arm64"}, platform: "linux/arm64"},
		{config: v1.ConfigFile{OS: "linux", Architecture: "arm", Variant: "v7"}, platform: "linux/arm/v7"},
	} {
		err := sboms.CheckPlatform(&tc.config, requested)
		if err == nil {
			t.Fatalf("CheckPlatform(%s) accepted the image", tc.platform)
		}
		stderr := "bomscan-engine: " + err.Error() + "\n"
		detect := exec.Command("grep", "-qE", patterns[0][2])
		detect.Stdin = strings.NewReader(stderr)
		if err := detect.Run(); err != nil {
			t.Fatalf("the action does not detect %q: %v", stderr, err)
		}
		extract := exec.Command("grep", "-oE", patterns[1][2])
		extract.Stdin = strings.NewReader(stderr)
		out, err := extract.Output()
		got := strings.TrimPrefix(strings.SplitN(string(out), "\n", 2)[0], "image platform ")
		if err != nil || got != tc.platform {
			t.Fatalf("the action extracts platform %q from %q (%v), want %q", got, stderr, err, tc.platform)
		}
	}
}
