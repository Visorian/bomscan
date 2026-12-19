package recipe

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func inspectHints(t *testing.T, dockerfile string) *SourceHints {
	t.Helper()
	hints, err := InspectSource(strings.NewReader(dockerfile))
	if err != nil {
		t.Fatal(err)
	}
	return hints
}

func TestInspectGoRuntime(t *testing.T) {
	hints := inspectHints(t, `FROM golang:alpine AS builder
ARG VERSION=dev
COPY . /app
WORKDIR /app
RUN npm ci && npm run package && \
    licenses report ./... > notices.txt && \
    CGO_ENABLED=0 go build -ldflags "-s -w -X main.version=${VERSION}" -o /tool
FROM alpine:latest
MAINTAINER Example Team <team@example.invalid>
COPY --from=0 /tool /bin/tool
RUN apk upgrade --no-cache && apk add --no-cache tzdata ca-certificates && \
    ln -sf /bin/tool /usr/bin/alias && ln -sf /bin/tool /usr/local/bin/alias
EXPOSE 80
HEALTHCHECK CMD ["/bin/tool", "ready"]
ENTRYPOINT ["/bin/tool"]`)
	want := &SourceRuntime{
		Builder: "golang:alpine", Context: true, Base: "alpine:latest", BuilderCommand: 3, WorkDir: "/app",
		BuildArgs: []string{"build", "-ldflags", "-s -w -X main.version=dev", "-o", "/tool"},
		Binary:    "/bin/tool", Upgrade: true, Packages: []string{"tzdata", "ca-certificates"},
		Links: []SourceLink{{Path: "/usr/bin/alias", Target: "/bin/tool"}, {Path: "/usr/local/bin/alias", Target: "/bin/tool"}},
	}
	if hints.Script != "package" || hints.GoEntry != "." || !reflect.DeepEqual(hints.Runtime, want) {
		t.Fatalf("got script %q, entry %q, runtime %+v", hints.Script, hints.GoEntry, hints.Runtime)
	}
}

func TestInspectGoBuildContext(t *testing.T) {
	const remapped = "FROM golang AS builder\nWORKDIR /app\nCOPY src .\nRUN go build -o /out .\nFROM scratch\nCOPY --from=builder /out /out"
	if got := inspectHints(t, remapped).Runtime; got != nil {
		t.Fatalf("treated src as the checkout root: %+v", got)
	}
	for _, tc := range []struct {
		name, commands string
		context        bool
	}{
		{"working directory", "COPY ./ ./\nRUN go build -o /out .", true},
		{"other directory", "COPY . /other\nRUN go build -o /out .", false},
		{"disabled stamping", "COPY . .\nRUN go build -buildvcs=false -o /out .", false},
		{"single file", "COPY . .\nRUN go build -o /out main.go", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := inspectHints(t, "FROM golang AS builder\nWORKDIR /app\n"+tc.commands+"\nFROM scratch\nCOPY --from=builder /out /out").Runtime
			if got == nil || got.Context != tc.context {
				t.Fatalf("unexpected context in %+v", got)
			}
		})
	}
}

func TestInspectStagedExecutable(t *testing.T) {
	hints := inspectHints(t, `ARG BASE=registry.example/static:nonroot
FROM --platform=$BUILDPLATFORM debian AS build
COPY server /server
RUN setcap cap_net_bind_service=+p /server
FROM ${BASE}
COPY --from=build /server /server
USER 65532:65532
WORKDIR /
ENTRYPOINT ["/server"]`)
	want := &SourceRuntime{
		Base: "registry.example/static:nonroot", Prebuilt: "server", Binary: "/server",
		Capability: "cap_net_bind_service=+p", Packages: []string{}, Links: []SourceLink{},
	}
	if !reflect.DeepEqual(hints.Runtime, want) {
		t.Fatalf("got runtime %+v", hints.Runtime)
	}
}

func TestInspectCrossBuild(t *testing.T) {
	const dockerfile = `ARG TOOLCHAIN=1.25
FROM golang:${TOOLCHAIN}-alpine AS base
FROM base AS builder
WORKDIR /workspace
RUN xx-go build -trimpath -a -o cli main.go
RUN setcap cap_net_bind_service=+ep /workspace/cli
FROM alpine:3.22
RUN apk --no-cache add ca-certificates && update-ca-certificates
COPY --from=builder /workspace/cli /usr/local/bin/
ENTRYPOINT ["cli"]`
	hints := inspectHints(t, dockerfile)
	want := &SourceRuntime{
		Builder: "golang:1.25-alpine", Base: "alpine:3.22", Binary: "/usr/local/bin/cli",
		BuilderStage: 1, BuilderCommand: 1, WorkDir: "/workspace", Capability: "cap_net_bind_service=+ep",
		Packages: []string{"ca-certificates"}, InstallBeforeCopy: true, UpdateCertificates: true, Links: []SourceLink{},
	}
	if hints.GoEntry != "main.go" || !reflect.DeepEqual(hints.Runtime, want) {
		t.Fatalf("unexpected hints %+v, runtime %+v", hints, hints.Runtime)
	}
	for _, invalid := range []string{
		strings.Replace(dockerfile, "WORKDIR /workspace", "WORKDIR /other", 1),
		strings.Replace(dockerfile, "ca-certificates &&", "tzdata &&", 1),
		strings.Replace(dockerfile, "update-ca-certificates", "update-ca-certificates --fresh", 1),
	} {
		if got := inspectHints(t, invalid).Runtime; got != nil {
			t.Errorf("unexpected runtime %+v for %q", got, invalid)
		}
	}
}

func TestInspectGoMakeTarget(t *testing.T) {
	const dockerfile = `ARG ARCH
FROM golang:1.24.4 AS builder
WORKDIR /src
COPY go.mod .
RUN go mod download
COPY Makefile Makefile
RUN make api
FROM gcr.io/distroless/static:latest-$ARCH
COPY --from=builder /src/api /
ENTRYPOINT ["/api"]`
	hints := inspectHints(t, dockerfile)
	rt := hints.Runtime
	if rt == nil || rt.Builder != "golang:1.24.4" || rt.Prebuilt != "" || rt.Binary != "/api" ||
		rt.Base != "gcr.io/distroless/static:latest-amd64" || rt.MakeTarget != "api" || rt.WorkDir != "/src" || rt.BuilderCommand != 4 {
		t.Fatalf("unexpected make runtime %+v", rt)
	}
	for _, invalid := range []string{
		strings.Replace(dockerfile, "make api", "make build", 1),
		strings.Replace(dockerfile, "COPY Makefile Makefile", "", 1),
		strings.Replace(dockerfile, "RUN go mod download", "", 1),
		strings.Replace(dockerfile, `ENTRYPOINT ["/api"]`, `ENTRYPOINT ["/other"]`, 1),
	} {
		if got := inspectHints(t, invalid).Runtime; got != nil {
			t.Errorf("unexpected runtime %+v for %q", got, invalid)
		}
	}
}

func TestInspectRuntimeRequiresSupportedSteps(t *testing.T) {
	const builder = "FROM golang AS build\nRUN go build -o=/out ./cmd/server\n"
	const copyBinary = "COPY --from=build /out /server"
	const final = builder + "FROM alpine\n" + copyBinary + "\n"
	hints := inspectHints(t, builder+"FROM scratch\n"+copyBinary)
	if hints.Runtime == nil || hints.Runtime.Base != "scratch" || hints.GoEntry != "./cmd/server" {
		t.Fatalf("missing scratch runtime: %+v", hints)
	}
	for _, dockerfile := range []string{
		"FROM alpine\nCOPY server /server",
		"FROM debian AS base\nCOPY LICENSE /LICENSE\nFROM scratch\nCOPY --from=base /LICENSE /LICENSE",
		"FROM debian AS base\nCOPY server /server\nFROM scratch\nCOPY --from=base /server /server\nENTRYPOINT [\"/other\"]",
		builder + "FROM build\n" + copyBinary,
		builder + "FROM scratch\n" + copyBinary + "\nRUN apk add test",
		builder + "FROM alpine\nRUN apk upgrade\n" + copyBinary + "\nRUN apk add tzdata",
		builder + "FROM alpine\nCOPY --from=other /out /server",
		builder + "FROM alpine\nCOPY --from=0 /other /server",
		builder + "FROM alpine\nCOPY --from=0 --chmod=755 /out /server",
		builder + "FROM alpine\nCOPY --from=0 /out ../server",
		builder + "FROM alpine\nCOPY --from=0 /out /.",
		builder + "FROM alpine\nCOPY --from=0 /out /..",
		builder + "FROM alpine\nCOPY --from=0 /out /bin/../",
		builder + "FROM alpine\nCOPY --from=0 /out /bin/$NAME",
		builder + "RUN mv /different /out\nFROM alpine\n" + copyBinary,
		builder + "RUN go build -o /out ./cmd/other\nFROM alpine\n" + copyBinary,
		builder + "RUN go build -o /out ./cmd/server\nFROM alpine\n" + copyBinary,
		builder + "COPY out /out\nFROM alpine\n" + copyBinary,
		final + copyBinary,
		final + "RUN --mount=type=cache,target=/cache apk add tzdata",
		final + "RUN apk add --allow-untrusted tzdata",
		final + "RUN apk add tzdata=1.2",
		final + "RUN apk add $(cat packages)",
		final + "RUN apk add tzdata && rm /etc/config",
		final + "RUN ln -sf /other /bin/foo",
		final + "RUN ln -sf /server /usr/../foo",
		final + "RUN ln -sf /server /server",
		final + "RUN ln -sf /server /server/foo",
		final + "RUN ln -sf /server /bin && ln -sf /server /bin/foo",
		final + "RUN ln -sf /server /bin/foo && ln -sf /server /bin/foo",
	} {
		if got := inspectHints(t, dockerfile).Runtime; got != nil {
			t.Errorf("unexpected runtime %+v for %q", got, dockerfile)
		}
	}
}

func TestInspectBuildScript(t *testing.T) {
	for commands, want := range map[string]string{
		"RUN pnpm install --frozen-lockfile\nRUN pnpm build:docker": "build:docker",
		"RUN npm run assemble:web":                                  "assemble:web",
		"RUN npm run build && npm run package":                      "",
		"RUN yarn build\nFROM node\nRUN pnpm build:docker":          "",
		"RUN npm run $SCRIPT":                                       "",
		"RUN npm run build -- --minify":                             "",
		"RUN echo 'one && npm run build && two'":                    "",
		"RUN cd web && npm run build":                               "",
	} {
		if got := inspectHints(t, "FROM node\n"+commands).Script; got != want {
			t.Errorf("script for %q = %q, want %q", commands, got, want)
		}
	}
}

func TestStagedFileCapabilities(t *testing.T) {
	hints := inspectHints(t, `FROM debian AS build
COPY server /server
RUN setcap cap_net_bind_service=+p /server
RUN setcap cap_bpf=eip /server
FROM scratch
COPY --from=build /server /bin/renamed
ENTRYPOINT ["/bin/renamed"]`)
	if hints.Runtime == nil || hints.Runtime.Binary != "/bin/renamed" {
		t.Fatalf("unexpected runtime %+v", hints.Runtime)
	}
	for spec, want := range map[string]string{
		hints.Runtime.Capability:  "0100000200000000000000008000000080000000",
		"cap_net_bind_service=+p": "0000000200040000000000000000000000000000",
	} {
		got, err := (&SourceRuntime{Capability: spec}).FileCapability()
		if err != nil || fmt.Sprintf("%x", got) != want {
			t.Errorf("%s = %x, %v, want %s", spec, got, err, want)
		}
	}
	if _, err := (&SourceRuntime{Capability: "cap_unknown=ep"}).FileCapability(); err == nil {
		t.Fatal("accepted unknown capability")
	}
}
