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

func TestInventoryImplicitGoOutput(t *testing.T) {
	const input = inventoryBuilder + `RUN CGO_ENABLED=0 go build -ldflags "-s -w" .
RUN ./scripts/check.sh
FROM alpine:3
COPY --from=build /src/service/service /usr/bin/service
WORKDIR /state
RUN set -eux; addgroup -g 1001 app; adduser -u 1001 -G app -D app
RUN chown -R app:app /state
ENTRYPOINT ["/usr/bin/service"]`
	rt := inspectHints(t, input).Runtime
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
		if got := inspectHints(t, strings.Replace(input, tc.from, tc.to, 1)).Runtime; got != nil {
			t.Errorf("accepted %q: %+v", tc.to, got)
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
	rt := inspectHints(t, inventoryBuilder+`RUN CGO_ENABLED=0 GOOS=linux go build
FROM alpine
RUN apk add --no-cache -U git curl
WORKDIR /opt/service/
COPY --from=build /src/service ./
COPY --from=build /src/service/service /bin/
RUN echo "alias cli=service" >> ~/.profile
ENTRYPOINT ["service"]`).Runtime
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
		rt := inspectHints(t, tc.stage+rest).Runtime
		if rt == nil || rt.Context != tc.want {
			t.Errorf("%s unexpected %+v", tc.stage, rt)
		}
	}
}
