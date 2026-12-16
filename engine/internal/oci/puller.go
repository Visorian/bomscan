package oci

import (
	"context"
	"os"
	"sync"

	"github.com/google/go-containerregistry/pkg/authn"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

var (
	pullersMu sync.Mutex
	pullers   = make(map[string]*remote.Puller)
)

func getSharedPuller() (*remote.Puller, error) {
	key := os.Getenv("DOCKER_CONFIG")
	pullersMu.Lock()
	defer pullersMu.Unlock()
	if p, ok := pullers[key]; ok {
		return p, nil
	}
	p, err := remote.NewPuller(
		remote.WithAuthFromKeychain(authn.DefaultKeychain),
	)
	if err != nil {
		return nil, err
	}
	pullers[key] = p
	return p, nil
}

func sharedPullOptions(ctx context.Context, extra ...remote.Option) []remote.Option {
	opts := make([]remote.Option, 0, len(extra)+2)
	opts = append(opts, remote.WithContext(ctx))
	if p, err := getSharedPuller(); err == nil && p != nil {
		opts = append(opts, remote.Reuse(p))
	} else {
		opts = append(opts, remote.WithAuthFromKeychain(authn.DefaultKeychain))
	}
	opts = append(opts, extra...)
	return opts
}

func sharedPlatformRemoteOptions(ctx context.Context, platform v1.Platform) []remote.Option {
	return sharedPullOptions(ctx, remote.WithPlatform(platform))
}
