package sboms

import (
	"fmt"

	"github.com/Visorian/bomscan/engine/internal/errcode"
	v1 "github.com/google/go-containerregistry/pkg/v1"
)

// CheckPlatform rejects an image whose config is not for the requested platform.
func CheckPlatform(cfg *v1.ConfigFile, requested v1.Platform) error {
	if cfg.OS != requested.OS || cfg.Architecture != requested.Architecture ||
		(requested.Variant != "" && cfg.Variant != "" && cfg.Variant != requested.Variant) {
		return PlatformMismatch(
			fmt.Errorf("image platform %s/%s/%s does not match %s", cfg.OS, cfg.Architecture, cfg.Variant, requested.String()),
			&v1.Platform{OS: cfg.OS, Architecture: cfg.Architecture, Variant: cfg.Variant}, requested)
	}
	return nil
}

// PlatformMismatch adds the platform an image reports, so a caller can ask for
// that one. An index without a match reports none.
func PlatformMismatch(err error, reported *v1.Platform, requested v1.Platform) error {
	return &errcode.Failure{
		Code: errcode.PlatformMismatch,
		Err:  err,
		Details: struct {
			Platform  *Platform `json:"platform,omitempty"`
			Requested *Platform `json:"requested,omitempty"`
		}{PlatformOf(reported), PlatformOf(&requested)},
	}
}
