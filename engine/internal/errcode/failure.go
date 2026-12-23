package errcode

import "errors"

// These codes have a Failure, so their messages stay as they were before codes existed.
const (
	// PlatformMismatch means the image is not for the requested platform.
	PlatformMismatch = "platform-mismatch"
	// UnsupportedEcosystem means the native cataloger cannot cover the image and no other one did.
	UnsupportedEcosystem = "unsupported-ecosystem"
	// MissingSignature means a public key was given but nothing signed was found.
	MissingSignature = "missing-signature"
	// InvalidSignature means an attestation exists but none holds for the image and the given keys.
	InvalidSignature = "invalid-signature"
	// LimitExceeded means an input is larger than the engine reads.
	LimitExceeded = "limit-exceeded"
	// InvalidArchive means an image archive is damaged, unsupported or ambiguous.
	InvalidArchive = "invalid-archive"
	// TempUnavailable means the engine cannot write to its temporary directory.
	TempUnavailable = "temp-unavailable"
	// NotFound means the registry has no such image or artifact.
	NotFound = "not-found"
	// AccessDenied means the registry refused the credentials or their absence.
	AccessDenied = "access-denied"
	// Failed is any failure without a code of its own.
	Failed = "failed"
)

// Failure gives an error a code without changing its message.
type Failure struct {
	Code    string
	Err     error
	Details any // Encoded as a JSON object, or nil.
}

func (f *Failure) Error() string { return f.Err.Error() }
func (f *Failure) Unwrap() error { return f.Err }

// As lets Of read the code.
func (f *Failure) As(target any) bool {
	if coded, ok := target.(**Error); ok {
		*coded = &Error{Code: f.Code, Err: f.Err}
		return true
	}
	return false
}

// DetailsOf returns what err adds to its code, or nil.
func DetailsOf(err error) any {
	var failure *Failure
	if errors.As(err, &failure) {
		return failure.Details
	}
	return nil
}
