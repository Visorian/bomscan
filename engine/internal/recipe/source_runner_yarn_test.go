package recipe

import (
	"slices"
	"strings"
	"testing"
)

func TestSourceRunnerYarnProductionStage(t *testing.T) {
	const dockerfile = `FROM node:24-alpine AS build
WORKDIR /app
COPY package.json yarn.lock ./
RUN yarn install --frozen-lockfile --network-timeout 600000
COPY . .
RUN yarn build

FROM node:24-alpine AS deps
WORKDIR /app
COPY package.json yarn.lock ./
RUN yarn install --production --frozen-lockfile --network-timeout 600000 \
  && yarn cache clean

FROM node:24-alpine
WORKDIR /app
RUN apk upgrade --no-cache \
 && apk add --no-cache tzdata tini iputils-ping \
 && apk add --no-cache --virtual .setcap libcap-setcap \
 && setcap cap_net_raw+ep "$(readlink -f "$(command -v ping)")" \
 && apk del .setcap \
 && rm -rf /usr/local/lib/node_modules/npm /usr/local/bin/npm /usr/local/bin/npx
COPY --from=deps /app/node_modules ./node_modules
COPY --from=build /app/dist ./dist
COPY --from=build /app/server.js ./server.js
COPY --from=build /app/package.json ./package.json
COPY --chown=node:node --from=build /app/user-data/conf.yml ./user-data/conf.yml
USER 1000:1000
ENTRYPOINT ["/sbin/tini", "--"]
CMD ["node", "server.js"]`

	h := inspectHints(t, dockerfile)
	if h.Runner != nil {
		t.Fatalf("unexpected pnpm runner %+v", h.Runner)
	}
	got := h.RunnerYarn
	if got == nil {
		t.Fatal("expected runnerYarn hint")
	}
	if got.Base != "node:24-alpine" || got.WorkDir != "/app" || !got.Upgrade || !got.RemoveNpm || !got.CopyPackageJSON {
		t.Fatalf("unexpected runnerYarn %+v", got)
	}
	if !slices.Equal(got.APK, []string{"tzdata", "tini", "iputils-ping"}) {
		t.Fatalf("unexpected runnerYarn APK %+v", got.APK)
	}

	// Context copy of package.json and plain config is also accepted.
	ctxCopy := strings.Replace(dockerfile, "COPY --from=build /app/package.json ./package.json", "COPY package.json ./package.json\nCOPY conf.yml ./conf.yml", 1)
	if got2 := inspectHints(t, ctxCopy).RunnerYarn; got2 == nil || !got2.CopyPackageJSON {
		t.Fatalf("expected context package.json copy to work: %+v", got2)
	}

	for _, tc := range []struct{ name, from, to string }{
		{"inconsistent toolchains", "node:24-alpine AS deps", "node:22-alpine AS deps"},
		{"wrong staged manifest", "COPY . .", "COPY packages/api/package.json /app/package.json"},
		{"manifest from another directory", "COPY --from=build /app/package.json", "COPY --from=build /app/packages/api/package.json"},
		{"missing --production", "--production --frozen-lockfile", "--frozen-lockfile"},
		{"missing --frozen-lockfile", "--production --frozen-lockfile", "--production"},
		{"extra command in deps stage", "&& yarn cache clean", "&& node scripts/patch.js"},
		{"unclosed virtual apk", "&& apk del .setcap ", ""},
		{"deletes non-virtual apk", "apk del .setcap", "apk del busybox"},
		{"arbitrary rm -rf", "/usr/local/bin/npx", "/app/server.js"},
		{"copies node_modules from build stage", "COPY --from=deps /app/node_modules", "COPY --from=build /app/node_modules"},
		{"copies arbitrary context directory", "COPY --from=build /app/dist ./dist", "COPY src ./src"},
		{"overwrites apk db", "COPY --from=build /app/server.js ./server.js", "COPY --from=build /app/server.js /lib/apk/db/installed"},
	} {
		if bad := inspectHints(t, strings.Replace(dockerfile, tc.from, tc.to, 1)).RunnerYarn; bad != nil {
			t.Errorf("%s: unexpectedly accepted %+v", tc.name, bad)
		}
	}
}
