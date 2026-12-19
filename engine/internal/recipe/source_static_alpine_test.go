package recipe

import (
	"slices"
	"strings"
	"testing"
)

func TestStaticAlpineFrontendStage(t *testing.T) {
	const dockerfile = `FROM --platform=$BUILDPLATFORM node:26-alpine3.25 AS build-stage
WORKDIR /app
COPY package.json pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile
COPY . .
RUN pnpm build

FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
ENV GID=1000 UID=1000
RUN addgroup -S lighttpd -g ${GID} && adduser -D -S -u ${UID} lighttpd lighttpd && \
    apk add -U --no-cache tzdata lighttpd
WORKDIR /www
COPY lighttpd.conf /lighttpd.conf
COPY entrypoint.sh /entrypoint.sh
COPY --from=build-stage --chown=${UID}:${GID} /app/dist /www/
COPY --from=build-stage --chown=${UID}:${GID} /app/dist/assets /www/default-assets
USER ${UID}:${GID}
ENTRYPOINT ["/bin/sh", "/entrypoint.sh"]`

	h := inspectHints(t, dockerfile)
	if h.StaticBase != "" {
		t.Fatalf("unexpected nginx staticBase %q", h.StaticBase)
	}
	got := h.StaticAlpine
	if got == nil {
		t.Fatal("expected staticAlpine hint")
	}
	if got.Base != "alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc" {
		t.Errorf("base = %q", got.Base)
	}
	if !slices.Equal(got.Packages, []string{"tzdata", "lighttpd"}) || got.Upgrade {
		t.Errorf("unexpected plan %+v", got)
	}

	withUpgradeAndVirtual := strings.Replace(
		dockerfile,
		"apk add -U --no-cache tzdata lighttpd",
		"apk upgrade --no-cache && apk add --no-cache tzdata lighttpd && apk add --no-cache -t .tmp curl && apk del .tmp",
		1,
	)
	got2 := inspectHints(t, withUpgradeAndVirtual).StaticAlpine
	if got2 == nil || !got2.Upgrade || !slices.Equal(got2.Packages, []string{"tzdata", "lighttpd"}) {
		t.Fatalf("unexpected upgraded plan %+v", got2)
	}

	for _, tc := range []struct{ name, from, to string }{
		{"copies node_modules", "/app/dist /www/", "/app/node_modules /www/"},
		{"copies package.json", "COPY lighttpd.conf /lighttpd.conf", "COPY package.json /www/package.json"},
		{"copies binary from context", "COPY lighttpd.conf /lighttpd.conf", "COPY server /usr/local/bin/server"},
		{"overwrites apk db", "COPY lighttpd.conf /lighttpd.conf", "COPY lighttpd.conf /lib/apk/db/installed"},
		{"unclosed virtual", "apk add -U --no-cache tzdata lighttpd", "apk add -t .tmp tzdata"},
		{"deletes non-virtual package", "apk add -U --no-cache tzdata lighttpd", "apk add --no-cache tzdata && apk del busybox"},
		{"runs arbitrary shell", "apk add -U --no-cache tzdata lighttpd", "curl https://example.com/a -o /tmp/a"},
		{"ships manifest", "/app/dist /www/", "/app/dist/package.json /www/package.json"},
		{"ships server script", "/app/dist /www/", "/app/dist/server.js /www/server.js"},
		{"ships server directory", "/app/dist /www/", "/app/dist/server /www/server"},
		{"ships outside document root", "/app/dist /www/", "/app/dist /usr/local/bin/"},
		{"copies non-static dir", "/app/dist /www/", "/app/server /www/"},
	} {
		if bad := inspectHints(t, strings.Replace(dockerfile, tc.from, tc.to, 1)).StaticAlpine; bad != nil {
			t.Errorf("%s: unexpectedly accepted %+v", tc.name, bad)
		}
	}
}
