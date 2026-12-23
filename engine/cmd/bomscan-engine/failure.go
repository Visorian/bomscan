package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/Visorian/bomscan/engine/internal/errcode"
	"github.com/Visorian/bomscan/engine/internal/oci"
)

// jsonErrorsEnv carries --json-errors from the engine to its worker.
const jsonErrorsEnv = "BOMSCAN_ENGINE_JSON_ERRORS"

// workerReported is the exit status of a worker that has written its failure as
// JSON, so the engine does not write a second object.
const workerReported = 3

var errWorkerReported = errors.New("the worker failed")

// exit reports err and ends the process.
func exit(ctx context.Context, err error, worker bool) {
	asJSON := os.Getenv(jsonErrorsEnv) != ""
	switch {
	case !asJSON:
		fmt.Fprintln(os.Stderr, "bomscan-engine:", err)
	case !errors.Is(err, errWorkerReported):
		writeFailure(os.Stderr, err)
	}
	if asJSON && worker {
		os.Exit(workerReported)
	}
	if errors.Is(ctx.Err(), context.Canceled) {
		os.Exit(130)
	}
	var usage *usageError
	if errors.As(err, &usage) {
		os.Exit(2)
	}
	os.Exit(1)
}

// codeOf returns the code of err, or "" when it has none.
func codeOf(err error) string {
	if code := errcode.Of(err); code != "" {
		return code
	}
	return oci.ErrorCode(err)
}

func writeFailure(w io.Writer, err error) {
	code := codeOf(err)
	if code == "" {
		code = errcode.Failed
	}
	encoder := json.NewEncoder(w)
	encoder.SetEscapeHTML(false)
	_ = encoder.Encode(struct {
		Code    string `json:"code"`
		Message string `json:"message"`
		Details any    `json:"details,omitempty"`
	}{code, err.Error(), errcode.DetailsOf(err)})
}
