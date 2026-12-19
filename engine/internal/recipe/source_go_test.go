package recipe

import (
	"slices"
	"strings"
	"testing"
)

const goStage = `FROM --platform=$BUILDPLATFORM golang:alpine AS build
WORKDIR /src
COPY . .
`
const goRuntime = `
FROM scratch
COPY --from=build /src/tool /bin/tool
`

func TestInspectGoBuildArgs(t *testing.T) {
	for _, tc := range []struct {
		name, commands string
		want           []string
	}{
		{
			"environment in cross build",
			"ARG TARGETPLATFORM\nENV CGO_ENABLED=0\nRUN xx-go build -trimpath -a -o tool main.go",
			[]string{"build", "-trimpath", "-a", "-o", "tool", "main.go"},
		},
		{
			"platform arguments",
			"ARG TARGETOS\nARG TARGETARCH\nRUN GOOS=$TARGETOS GOARCH=$TARGETARCH CGO_ENABLED=0 go build -mod=readonly -tags netgo,osusergo -buildvcs=false -o=tool ./cmd/tool",
			[]string{"build", "-mod=readonly", "-tags", "netgo,osusergo", "-buildvcs=false", "-o=tool", "./cmd/tool"},
		},
		{
			"exec form",
			`ENV CGO_ENABLED=0
RUN ["go", "build", "-ldflags=-s -w", "-o", "tool", "."]`,
			[]string{"build", "-ldflags=-s -w", "-o", "tool", "."},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt := inspectHints(t, goStage+tc.commands+goRuntime).Runtime
			if rt == nil || !slices.Equal(rt.BuildArgs, tc.want) {
				t.Fatalf("want %q, got %+v", tc.want, rt)
			}
		})
	}
}

func TestInspectGoVersionArgument(t *testing.T) {
	const build = `RUN npm ci && CGO_ENABLED=0 go build -ldflags "-s -w -X main.version=${VERSION}" -o tool`
	for _, tc := range []struct {
		name, args, version, want string
	}{
		{"stage default", "ARG VERSION=dev", "", "dev"},
		{"verified release", "ARG VERSION=dev", "v2.1.3", "v2.1.3"},
		{"without default", "ARG VERSION", "v2.1.3", "v2.1.3"},
		{"environment wins", "ARG VERSION=dev\nENV VERSION=fixed", "v2.1.3", "fixed"},
		{"undeclared", "ARG OTHER=dev", "v2.1.3", ""},
		{"unsafe value", "ARG VERSION=dev", "v2.1.3 -tags test", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := InspectSourceWithVersion(strings.NewReader(goStage+tc.args+"\n"+build+goRuntime), tc.version)
			if err != nil {
				t.Fatal(err)
			}
			var want []string
			if tc.want != "" {
				want = []string{"build", "-ldflags", "-s -w -X main.version=" + tc.want, "-o", "tool"}
			}
			if got.Runtime == nil || !slices.Equal(got.Runtime.BuildArgs, want) {
				t.Fatalf("want %q, got %+v", want, got.Runtime)
			}
		})
	}
}

func TestInspectGoBuildArgsRequiresSupportedCommand(t *testing.T) {
	for _, commands := range []string{
		"RUN go build -o tool .",
		"ARG CGO_ENABLED\nRUN go build -o tool .",
		"ARG CGO_ENABLED=1\nRUN go build -o tool .",
		"ENV CGO_ENABLED=0\nRUN CGO_ENABLED=1 go build -o tool .",
		"ENV GOARCH=arm64\nRUN CGO_ENABLED=0 go build -o tool .",
		"ARG TARGETPLATFORM=linux/arm64\nRUN CGO_ENABLED=0 xx-go build -o tool .",
		"RUN CGO_ENABLED=0 GOOS=windows go build -o tool .",
		"ENV GOFLAGS=-tags=other\nRUN CGO_ENABLED=0 go build -o tool .",
		"ENV GOFLAGS=$UNDECLARED\nRUN CGO_ENABLED=0 go build -o tool .",
		"RUN GOFLAGS=-tags=other CGO_ENABLED=0 go build -o tool .",
		"RUN export GOFLAGS=-tags=other && CGO_ENABLED=0 go build -o tool .",
		"RUN CGO_ENABLED=0 go build -race -o tool .",
		"RUN CGO_ENABLED=0 go build -gcflags=-N -o tool .",
		"RUN CGO_ENABLED=0 go build -mod=vendor -o tool .",
		"RUN CGO_ENABLED=0 go build -buildvcs=true -o tool .",
		"RUN CGO_ENABLED=0 go build -tags=-overlay=other -o tool .",
		"RUN CGO_ENABLED=0 go build -tags $UNDECLARED -o tool .",
		"ARG FLAGS=\"netgo -trimpath\"\nRUN CGO_ENABLED=0 go build -tags $FLAGS -o tool .",
	} {
		rt := inspectHints(t, goStage+commands+goRuntime).Runtime
		if rt == nil || rt.BuildArgs != nil {
			t.Errorf("expected ordinary target discovery only for %q, got %+v", commands, rt)
		}
	}
}
