// Package errcode gives failures a stable code, so a caller can tell them apart
// without matching message text.
package errcode

import "errors"

// Renaming or removing a code breaks callers. docs/engine.md lists them.
const (
	// WorkerUnavailable means this worker cannot run the build with the chosen options.
	WorkerUnavailable = "worker-unavailable"
	// UnmappedID means a Dockerfile instruction needs a user or group that --id-map single lacks.
	UnmappedID = "unmapped-id"
	// BoundedUnsupported means the Dockerfile asks for something that --bounded refuses.
	BoundedUnsupported = "bounded-unsupported"
	// RunFailed means a RUN command started and failed.
	RunFailed = "run-failed"
)

// Error is a failure with a stable code, which its message ends with.
type Error struct {
	Code string
	Err  error
}

func (e *Error) Error() string { return e.Err.Error() + " [" + e.Code + "]" }
func (e *Error) Unwrap() error { return e.Err }

// Of returns the code of err, or "" when it has none.
func Of(err error) string {
	var coded *Error
	if errors.As(err, &coded) {
		return coded.Code
	}
	return ""
}
