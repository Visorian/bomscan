package recipe

import (
	"slices"
	"strings"
	"testing"
)

const inventoryBuilder = `FROM golang:1.26 AS build
WORKDIR /src/service
COPY . .
`

func serviceRuntime(t *testing.T, dockerfile string) *SourceRuntime {
	t.Helper()
	h, err := InspectSourceFiles(strings.NewReader(dockerfile), "", map[string]string{"go.mod": "module example.org/service\n"})
	if err != nil {
		t.Fatal(err)
	}
	return h.Runtime
}

func TestInventoryImplicitGoOutput(t *testing.T) {
	const input = inventoryBuilder + `RUN CGO_ENABLED=0 go build -ldflags "-s -w" .
RUN ./scripts/check.sh
FROM alpine:3
COPY --from=build /src/service/service /usr/bin/service
WORKDIR /state
RUN set -eux; addgroup -g 1001 app; adduser -u 1001 -G app -D app
RUN chown -R app:app /state
ENTRYPOINT ["/usr/bin/service"]`
	rt := serviceRuntime(t, input)
	want := []string{"build", "-ldflags", "-s -w", "-o", "/src/service/service", "."}
	if rt == nil || !rt.InventoryOnly || !rt.ImplicitOutput || rt.CheckScript != "scripts/check.sh" || !rt.Context || !slices.Equal(rt.BuildArgs, want) {
		t.Fatalf("unexpected runtime %+v", rt)
	}
	for _, tc := range []struct{ from, to string }{
		{"/src/service/service ", "/src/service/different "},
		{"COPY . .", "COPY src ./src"},
		{"RUN ./scripts/check.sh", "RUN ./scripts/rebuild.sh"},
		{"RUN ./scripts/check.sh", "RUN ./scripts/check.sh && mv /other service"},
		{"chown -R app:app /state", "chown -R app:app /state; apk del busybox"},
		{"ENTRYPOINT", "COPY --from=build /src/service/other /usr/bin/service\nENTRYPOINT"},
		{"ENTRYPOINT", "COPY --from=build /vendor /deps\nENTRYPOINT"},
		{"ENTRYPOINT", "CMD"},
	} {
		if got := serviceRuntime(t, strings.Replace(input, tc.from, tc.to, 1)); got != nil {
			t.Errorf("accepted %q: %+v", tc.to, got)
		}
	}
}

func TestInventoryModuleOutput(t *testing.T) {
	const input = `FROM golang:1.27-alpine AS build
WORKDIR /app
COPY . /app
RUN CGO_ENABLED=0 go build .
FROM alpine
WORKDIR /app
COPY --from=build /app/widget .
ENTRYPOINT ["/app/widget", "--config", "/app/config.yml"]`
	sameDir := strings.ReplaceAll(input, "/app/widget", "/app/app")
	h, err := InspectSourceFiles(strings.NewReader(sameDir), "", map[string]string{"go.mod": "module example.org/other\n"})
	if err != nil || h.Runtime != nil {
		t.Errorf("used the directory name in place of module evidence: %+v %v", h, err)
	}
	if h := inspectHints(t, input); h.Runtime != nil {
		t.Fatal("selected a binary without module evidence")
	}
	for _, src := range []string{"go.mod", "."} {
		prefix := "FROM scratch AS aux\nCOPY other.mod /go.mod\n"
		overlay := strings.Replace(input, "COPY . /app", "COPY . /app\nCOPY --from=aux "+src+" .", 1)
		h, err := InspectSourceFiles(strings.NewReader(prefix+overlay), "", map[string]string{"go.mod": "module example.org/widget\n"})
		if err != nil || h.Runtime != nil {
			t.Errorf("used checkout module after stage copy of %q: %+v %v", src, h, err)
		}
	}
	for _, module := range []string{"module example.org/widget", "module example.org/widget/v10", "// Header\nmodule \"example.org/widget/v2\" // module comment"} {
		h, err := InspectSourceFiles(strings.NewReader(input), "", map[string]string{"go.mod": module + "\n"})
		if err != nil {
			t.Fatal(err)
		}
		rt := h.Runtime
		if rt == nil || !rt.ImplicitOutput || rt.Context || rt.Binary != "/app/widget" || !slices.Equal(rt.BuildArgs, []string{"build", "-o", "/app/widget", "."}) {
			t.Fatalf("module %s produced %+v", module, rt)
		}
	}
	for _, mod := range []string{"", "module example.org/other", "module example.org/widget/v1"} {
		h, err := InspectSourceFiles(strings.NewReader(input), "", map[string]string{"go.mod": mod})
		if err != nil || h.Runtime != nil {
			t.Fatalf("accepted module %q: %+v %v", mod, h, err)
		}
	}
}

func TestInventoryCrossBuildDirectory(t *testing.T) {
	const input = inventoryBuilder + `ENV CGO_ENABLED=0
ARG VERSION=local
RUN cd cmd/api && xx-go build -ldflags "-X main.version=${VERSION}" && xx-verify api
FROM alpine:3
RUN apk add --no-cache curl
WORKDIR /bin/
COPY --from=build /src/service/cmd/api/api .
ENTRYPOINT ["/bin/api"]`
	h := inspectHints(t, input)
	rt := h.Runtime
	if rt == nil || !rt.InventoryOnly || !rt.InstallBeforeCopy || rt.Binary != "/bin/api" || h.GoEntry != "./cmd/api" || !slices.Equal(rt.BuildArgs, []string{"build", "-ldflags", "-X main.version=local", "-o", "/src/service/cmd/api/api", "./cmd/api"}) {
		t.Fatalf("got %q %+v", h.GoEntry, rt)
	}
	for _, tc := range []struct{ from, to string }{
		{"cd cmd/api", "cd cmd/../cmd/api"},
		{"cd cmd/api", "cd cmd/different"},
		{"xx-verify api", "xx-verify another"},
		{"xx-go build", "xx-go build -race"},
		{"xx-go build", "xx-go build -o custom"},
	} {
		if got := inspectHints(t, strings.Replace(input, tc.from, tc.to, 1)).Runtime; got != nil {
			t.Errorf("accepted %q: %+v", tc.to, got)
		}
	}
}

func TestInventoryAdditionalCopies(t *testing.T) {
	const input = inventoryBuilder + `RUN --mount=type=cache,target=/go/pkg/mod CGO_ENABLED=0 go build -installsuffix cgo -o api .
RUN mkdir /state
FROM scratch
COPY --from=build /state /state
COPY --from=build /tmp /tmp
COPY --from=build /src/service/api .
COPY --from=build /src/service/settings.yaml ./config/settings.yaml
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
ENTRYPOINT ["/api"]`
	rt := inspectHints(t, input).Runtime
	if rt == nil || !rt.InventoryOnly || rt.ImplicitOutput || rt.Binary != "/api" || !slices.Equal(rt.Files, []ScriptCopy{{Source: "settings.yaml", Path: "/config/settings.yaml"}}) {
		t.Fatalf("unexpected runtime %+v", rt)
	}
	for _, tc := range []struct{ from, to string }{
		{"/go/pkg/mod", "/src/service"},
		{"mkdir /state", "mkdir /other"},
		{"./config/settings.yaml", "../settings.yaml"},
		{"./config/settings.yaml", "./api/settings.yaml"},
		{"./config/settings.yaml", "/state/settings.yaml"},
	} {
		if got := inspectHints(t, strings.Replace(input, tc.from, tc.to, 1)).Runtime; got != nil {
			t.Errorf("accepted %q: %+v", tc.to, got)
		}
	}
}

func TestInventoryContextAndMakeOutput(t *testing.T) {
	rt := serviceRuntime(t, inventoryBuilder+`RUN CGO_ENABLED=0 GOOS=linux go build
FROM alpine
RUN apk add --no-cache -U git curl
WORKDIR /opt/service/
COPY --from=build /src/service ./
COPY --from=build /src/service/service /bin/
RUN echo "alias cli=service" >> ~/.profile
ENTRYPOINT ["service"]`)
	if rt == nil || !rt.InventoryOnly || rt.CopyContext != "/opt/service" || rt.CopyBinary != "/opt/service/service" || rt.Binary != "/bin/service" || !slices.Equal(rt.Packages, []string{"git", "curl"}) {
		t.Fatalf("unexpected context %+v", rt)
	}
	rt = inspectHints(t, inventoryBuilder+`RUN make build
FROM alpine
RUN apk update && apk add --no-cache ca-certificates && update-ca-certificates
COPY --from=build /src/service/dist/app /usr/bin/app
ENTRYPOINT ["/usr/bin/app"]`).Runtime
	if rt == nil || !rt.InventoryOnly || !rt.Context || rt.MakeTarget != "build" || rt.MakeOutput != "dist/app" || !rt.UpdateCertificates || rt.BuildArgs != nil {
		t.Fatalf("unexpected make runtime %+v", rt)
	}
}

func TestInventoryGitStamping(t *testing.T) {
	const rest = `
WORKDIR /src/service
COPY . .
RUN CGO_ENABLED=0 go build
FROM alpine
COPY --from=build /src/service/service /bin/service
ENTRYPOINT ["/bin/service"]`
	for _, tc := range []struct {
		stage string
		want  bool
	}{
		{"FROM golang:1.26 AS build", true},
		{"FROM golang:1.26-alpine3.23 AS build", false},
		{"FROM golang:alpine AS build\nRUN apk --no-cache --no-progress add make git", true},
		{"FROM golang:1-alpine AS build\nRUN apk add --no-cache git && apk del git", false},
	} {
		rt := serviceRuntime(t, tc.stage+rest)
		if rt == nil || rt.Context != tc.want {
			t.Errorf("%s unexpected %+v", tc.stage, rt)
		}
	}
}

func TestInventoryRejectsDifferentBuildInputs(t *testing.T) {
	const runtime = `
FROM scratch
WORKDIR /srv
COPY --from=build /bin/app /srv/app
ENTRYPOINT ["/srv/app"]`
	const run = "RUN CGO_ENABLED=0 go build -o /bin/app ."
	const copies = "COPY go.* ./\nCOPY internal ./internal\nCOPY main.go ./\n"
	input := strings.Replace(inventoryBuilder, "COPY . .\n", copies, 1)
	want := []string{"go.mod", "go.sum", "go.work", "go.work.sum", "internal", "main.go"}
	if got := inspectHints(t, input+run+runtime).Runtime; got == nil || !slices.Equal(got.SourcePaths, want) {
		t.Fatalf("lost selective builder inputs: %+v", got)
	}
	if got := inspectHints(t, input+"COPY --from=assets /dist ./internal\n"+run+runtime).Runtime; got != nil {
		t.Errorf("accepted generated sources overwriting the package: %+v", got)
	}
	for _, copies := range []string{"COPY backend/ .", "COPY backend .", "COPY backend/ /src/service/", "COPY backend/go.mod ./go.mod", "COPY main.go ./"} {
		input := strings.Replace(inventoryBuilder, "COPY . .", copies, 1) + run + runtime
		if got := inspectHints(t, input).Runtime; got != nil {
			t.Errorf("accepted remapped or incomplete %q: %+v", copies, got)
		}
	}
	const makeRuntime = `RUN make build
FROM alpine
WORKDIR /srv
COPY --from=build /src/service/dist/app /srv/app
ENTRYPOINT ["/srv/app"]`
	for _, env := range []string{"ENV GOFLAGS=-tags=enterprise", "ARG GOFLAGS=-tags=custom", "ENV GOOS=windows", "SHELL [\"bash\", \"-c\"]", "ENV TAGS=enterprise", "ARG TAGS=enterprise"} {
		if got := inspectHints(t, inventoryBuilder+env+"\n"+makeRuntime).Runtime; got != nil {
			t.Errorf("accepted %q: %+v", env, got)
		}
	}
	for _, final := range []string{runtime, strings.Replace(runtime, "WORKDIR /srv\n", "", 1)} {
		for _, cp := range []string{"COPY backend/ .", "COPY . .\nCOPY backend/ .", "COPY . .\nCOPY backend /src/service"} {
			recipe := strings.Replace(inventoryBuilder, "COPY . .", cp, 1) + run + final
			if got := inspectHints(t, recipe).Runtime; got != nil {
				t.Errorf("accepted remapped build root %q: %+v", cp, got)
			}
		}
	}
}

func TestInventoryMakeSelections(t *testing.T) {
	for _, tc := range []struct{ build, final, target string }{
		{"ARG ARCH\nARG VERSION\nRUN VERSION=${VERSION} make build.$ARCH", "FROM scratch\nCOPY --from=build /src/service/out/tool /bin/tool", "build.amd64"},
		{"RUN make build", "FROM scratch\nCOPY --from=build /usr/share/zoneinfo /usr/share/zoneinfo\nCOPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/\nCOPY --from=build /src/service/out/tool /bin/tool", "build"},
		{"RUN make build", "FROM alpine\nRUN apk upgrade --no-cache && apk add --no-cache ca-certificates\nCOPY --from=build /src/service/out/tool /bin/tool\nRUN ln -s /bin/tool /tool", "build"},
		{"ARG CGO_ENABLED=0\nRUN echo \"build\" && make\nRUN echo \"version\" && ./tool version", "FROM alpine\nARG APP_UID=1001\nRUN echo \"install\" && apk add --no-cache fuse3 && echo \"user_allow_other\" >> /etc/fuse.conf\nCOPY --from=build /src/service/tool /bin/\nRUN adduser -u \"${APP_UID}\" -D app", "tool"},
	} {
		h := inspectHints(t, inventoryBuilder+tc.build+"\n"+tc.final+"\nENTRYPOINT [\"/bin/tool\"]")
		if h.Runtime == nil || h.Runtime.MakeTarget != tc.target || h.Runtime.Binary != "/bin/tool" {
			t.Errorf("%s: %+v", tc.build, h.Runtime)
		}
	}
}

func TestInventoryOfficialGoWorkdir(t *testing.T) {
	const input = `FROM golang:1.25.0 AS build
ARG CGO_ENABLED=0
ARG VERSION=dev
COPY . .
RUN go build -o /tool -ldflags="-s -X 'example.org/tool.Version=${VERSION}'" ./cmd/tool
FROM debian:bookworm-slim
COPY --from=build --chmod=755 /tool /usr/local/bin/tool
ENTRYPOINT ["/usr/local/bin/tool"]`
	rt := inspectHints(t, input).Runtime
	if rt == nil || rt.WorkDir != "/go" || rt.Base != "debian:bookworm-slim" || !rt.Context {
		t.Fatalf("missing Debian inventory %+v", rt)
	}
	for _, bad := range []string{strings.Replace(input, "golang:", "custom/golang:", 1), strings.Replace(input, "755", "644", 1), strings.Replace(input, "=0", "=1", 1)} {
		if got := inspectHints(t, bad).Runtime; got != nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestInventoryDefaultGoRootRejectsOverlay(t *testing.T) {
	const input = `FROM golang:1.26 AS build
COPY . .
COPY other/ .
RUN CGO_ENABLED=0 go build -o /tool ./cmd/tool
FROM debian:bookworm-slim
COPY --from=build /tool /bin/tool
ENTRYPOINT ["/bin/tool"]`
	if got := inspectHints(t, input).Runtime; got != nil {
		t.Errorf("accepted overlay at the builder's default WORKDIR: %+v", got)
	}
}

func TestInventoryMakeInheritedDefaults(t *testing.T) {
	const input = inventoryBuilder + `ARG CGO_ENABLED=0
RUN make
FROM scratch
COPY --from=build /src/service/tool /bin/tool
CMD ["/bin/tool"]`
	if rt := inspectHints(t, input).Runtime; rt == nil || !rt.ImplicitOutput || !rt.DefaultMake {
		t.Errorf("missing implicit make output: %+v", rt)
	}
	for _, key := range []string{"BUILD_ARGS", "DATABASE"} {
		withGlobal := "ARG " + key + "=other\n" + strings.Replace(input, "RUN make", "ARG "+key+"\nRUN make", 1)
		if rt := inspectHints(t, withGlobal).Runtime; rt != nil {
			t.Errorf("accepted inherited %s override", key)
		}
	}
}
