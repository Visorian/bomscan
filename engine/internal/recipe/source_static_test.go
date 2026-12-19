package recipe

import (
	"strings"
	"testing"
)

func TestStaticNginxTarget(t *testing.T) {
	const base = "docker.io/library/nginx:stable-alpine3.23"
	const stages = "FROM node AS assets\nRUN npm ci\nRUN npm run build\nFROM " + base + "\n"
	const copySite = "COPY --from=assets /app/dist /usr/share/nginx/html\n"
	for _, tc := range []struct{ final, want string }{
		{copySite + "RUN mkdir -p /etc/nginx/templates && echo 'server { listen 80; }' > /etc/nginx/templates/default.conf.template\n", base},
		{"COPY ./site.conf /etc/nginx/conf.d/default.conf\nCOPY --from=assets /app/docs /usr/share/nginx/html\n", base},
		{copySite + "COPY config/nginx.conf /etc/nginx/nginx.conf\n", base},
		{copySite + "COPY site.conf /etc/nginx/conf.d/../../apk/db.conf\n", ""},
		{copySite + "COPY *.conf /etc/nginx/conf.d/app.conf\n", ""},
		{copySite + "COPY --from=assets /app/site.conf /etc/nginx/nginx.conf\n", ""},
		{copySite + "COPY package.json /etc/nginx/conf.d/app.conf\n", ""},
		{copySite + "RUN apk add curl\n", ""},
		{copySite + "COPY package.json /\n", ""},
		{"COPY --from=assets /app/node_modules /usr/share/nginx/html\n", ""},
	} {
		hints, err := InspectSource(strings.NewReader(stages + tc.final))
		if err != nil {
			t.Fatal(err)
		}
		if hints.StaticBase != tc.want {
			t.Errorf("%q: got %q, want %q", tc.final, hints.StaticBase, tc.want)
		}
	}
}
