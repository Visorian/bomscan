// Package scanarchive is the scan-archive command. The WASI module has only this
// command, so nothing here may import registry, build or process code.
package scanarchive

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/Visorian/bomscan/engine/internal/errcode"
	"github.com/Visorian/bomscan/engine/internal/imagearchive"
	"github.com/Visorian/bomscan/engine/internal/sboms"
	v1 "github.com/google/go-containerregistry/pkg/v1"
)

// Usage is the command line.
const Usage = "bomscan-engine scan-archive --platform linux/amd64 --service NAME [--allow-partial] ARCHIVE"

// UsageError is a mistake in the arguments.
type UsageError struct{ message string }

func (e *UsageError) Error() string { return e.message }

// Run scans one local archive and writes a bundle with one image to stdout. args
// starts with the name of the command. A failed scan writes nothing to stdout.
func Run(ctx context.Context, args []string, version string, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] != "scan-archive" {
		return &UsageError{"usage: " + Usage}
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	flags.SetOutput(stderr)
	platform := flags.String("platform", "", "platform of the image to scan, such as linux/amd64")
	service := flags.String("service", "", "name of the image in the bundle")
	allowPartial := flags.Bool("allow-partial", false, "return an inventory with its gaps instead of an error")
	if err := flags.Parse(args[1:]); errors.Is(err, flag.ErrHelp) {
		return nil
	} else if err != nil {
		return &UsageError{err.Error()}
	}
	if *platform == "" || *service == "" || flags.NArg() != 1 {
		return &UsageError{"scan-archive requires --platform, --service and one archive"}
	}
	requested, err := v1.ParsePlatform(*platform)
	if err != nil {
		return &UsageError{err.Error()}
	}
	if requested.OS != "linux" || requested.Architecture == "" {
		return &UsageError{"--platform must be linux/ARCHITECTURE[/VARIANT]"}
	}

	file, err := os.Open(flags.Arg(0))
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	scannedAt := time.Now().UTC().Format(time.RFC3339)
	inventory, err := imagearchive.Scan(ctx, file, info.Size(), imagearchive.Options{
		Platform:     requested,
		Version:      version,
		AllowPartial: *allowPartial,
	})
	if err != nil {
		return err
	}
	generator := &sboms.Generator{Name: "bomscan-engine", Version: version}
	bundle, err := json.Marshal(sboms.Bundle{
		Schema:    sboms.Schema,
		Generator: generator,
		ScannedAt: scannedAt,
		Images: []sboms.Image{{
			Service:      *service,
			Reference:    inventory.Reference,
			Digest:       inventory.Digest,
			Source:       "engine",
			Generator:    generator,
			Platform:     inventory.Platform,
			Verification: &sboms.Verification{Signature: sboms.NotChecked, TransparencyLog: sboms.NotChecked},
			Coverage:     &inventory.Coverage,
			SBOM:         inventory.SBOM,
		}},
	})
	if err != nil {
		return err
	}
	bundle = append(bundle, '\n')
	if len(bundle) > sboms.MaxBytes {
		return &errcode.Failure{
			Code: errcode.LimitExceeded,
			Err:  fmt.Errorf("bundle exceeds the %d bytes Bomscan reads", sboms.MaxBytes),
		}
	}
	_, err = stdout.Write(bundle)
	return err
}
