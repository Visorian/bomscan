package recipe

import (
	"slices"
	"strings"
	"testing"
)

func TestInventorySelectiveMakeAndRuntimeDownloads(t *testing.T) {
	const dockerfile = `FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868 AS build
ARG TARGETOS
ARG TARGETARCH
ENV GOOS=$TARGETOS
ENV GOARCH=$TARGETARCH
WORKDIR /k9s
COPY go.mod go.sum ./
RUN go mod download
COPY main.go Makefile ./
COPY internal internal
COPY cmd cmd
RUN apk --no-cache add --update make \
  && make build

FROM alpine:3.25.0@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
ARG KUBECTL_VERSION="v1.37.0"
ARG TARGETARCH
COPY --from=build /k9s/execs/k9s /bin/k9s
RUN apk --no-cache add --update ca-certificates \
  && apk --no-cache add --update -t deps curl vim \
  && curl -f -L https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/${TARGETARCH}/kubectl -o /usr/local/bin/kubectl \
  && chmod +x /usr/local/bin/kubectl \
  && apk del --purge deps
ENTRYPOINT [ "/bin/k9s" ]`

	h := inspectHints(t, dockerfile)
	rt := h.Runtime
	if rt == nil {
		t.Fatal("expected runtime hint")
	}
	wantPaths := []string{"go.mod", "go.sum", "main.go", "Makefile", "internal", "cmd"}
	wantDownloads := []RuntimeDownload{{
		URL:        "https://dl.k8s.io/release/v1.37.0/bin/linux/amd64/kubectl",
		Path:       "/usr/local/bin/kubectl",
		Executable: true,
	}}
	if !rt.InventoryOnly || rt.MakeTarget != "build" || rt.MakeOutput != "execs/k9s" || rt.Binary != "/bin/k9s" || rt.WorkDir != "/k9s" {
		t.Fatalf("unexpected runtime metadata %+v", rt)
	}
	if !slices.Equal(rt.SourcePaths, wantPaths) || !slices.Equal(rt.Packages, []string{"ca-certificates"}) || !slices.Equal(rt.Downloads, wantDownloads) {
		t.Fatalf("unexpected runtime inputs %+v", rt)
	}

	// Download before COPY --from=build and wget download both work without false conflict.
	beforeCopy := `FROM golang:1.27.5-alpine3.24 AS build
WORKDIR /app
COPY . .
RUN make build
FROM alpine:3.25
RUN apk add --no-cache -t deps wget \
  && wget -q -O /usr/local/bin/helper https://example.org/releases/v1.0.0/helper \
  && chmod 755 /usr/local/bin/helper \
  && apk del deps
COPY --from=build /app/out/tool /usr/local/bin/tool
ENTRYPOINT ["/usr/local/bin/tool"]`
	rt2 := inspectHints(t, beforeCopy).Runtime
	if rt2 == nil || len(rt2.Downloads) != 1 || rt2.Downloads[0].Path != "/usr/local/bin/helper" || !rt2.Downloads[0].Executable || !rt2.InstallBeforeCopy {
		t.Fatalf("unexpected before-copy wget runtime %+v", rt2)
	}

	for _, tc := range []struct{ name, from, to string }{
		{"non-https download", "https://dl.k8s.io", "http://dl.k8s.io"},
		{"private localhost download", "dl.k8s.io", "api.localhost"},
		{"internal domain download", "dl.k8s.io", "mirror.internal"},
		{"ip literal download", "dl.k8s.io", "127.0.0.1"},
		{"query string download", "/kubectl", "/kubectl?token=1"},
		{"unexpanded variable", "${KUBECTL_VERSION}", "${UNKNOWN_VERSION}"},
		{"missing ARG TARGETOS", "ARG TARGETOS\n", ""},
		{"wrong GOOS", "ENV GOOS=$TARGETOS", "ENV GOOS=darwin"},
		{"unclosed virtual deps", "&& apk del --purge deps", ""},
		{"deletes non-virtual package", "apk del --purge deps", "apk del --purge ca-certificates"},
		{"download collides with binary", "-o /usr/local/bin/kubectl", "-o /bin/k9s"},
		{"download overwrites apk db", "-o /usr/local/bin/kubectl", "-o /lib/apk/db/installed"},
		{"chmod on unknown path", "chmod +x /usr/local/bin/kubectl", "chmod +x /bin/k9s"},
		{"selective copy omits Makefile", "COPY main.go Makefile ./", "COPY main.go ./"},
	} {
		if bad := inspectHints(t, strings.Replace(dockerfile, tc.from, tc.to, 1)).Runtime; bad != nil {
			t.Errorf("%s: unexpectedly accepted %+v", tc.name, bad)
		}
	}
}
