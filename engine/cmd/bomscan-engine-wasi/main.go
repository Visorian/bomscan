// Command bomscan-engine-wasi is bomscan-engine reduced to scan-archive. Built for
// WASI preview 1, it runs in a sandbox that grants it only the archive and a
// temporary directory. Its arguments, output and exit status match the engine's.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/Visorian/bomscan/engine/internal/errcode"
	"github.com/Visorian/bomscan/engine/internal/scanarchive"
)

var version = "dev"

func main() {
	args := os.Args[1:]
	asJSON := len(args) > 0 && args[0] == "--json-errors"
	if asJSON {
		args = args[1:]
	}
	err := scanarchive.Run(context.Background(), args, version, os.Stdout, os.Stderr)
	if err == nil {
		return
	}
	if asJSON {
		errcode.WriteJSON(os.Stderr, errcode.Of(err), err)
	} else {
		fmt.Fprintln(os.Stderr, "bomscan-engine:", err)
	}
	if errors.As(err, new(*scanarchive.UsageError)) {
		os.Exit(2)
	}
	os.Exit(1)
}
