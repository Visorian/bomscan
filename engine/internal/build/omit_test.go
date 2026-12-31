package build

import (
	"slices"
	"strings"
	"testing"

	"github.com/Visorian/bomscan/engine/internal/recipe"
)

func TestOmitCopies(t *testing.T) {
	// Stage 0 is ui and stage 1 is build in most cases.
	const (
		ui    = "FROM scratch AS ui\nRUN pnpm build\n"
		build = "FROM scratch AS build\nWORKDIR /src\nCOPY . .\n"
		embed = "COPY --from=ui /dist ./ui/dist\n"
		goRun = "RUN go build -o /app ./cmd\n"
		final = "FROM scratch\nCOPY --from=build /app /app\n"
	)
	for _, tc := range []struct {
		name, dockerfile string
		copies           int
		pruned           []int
	}{
		{name: "embedded directory", dockerfile: ui + build + embed + goRun + final, copies: 1, pruned: []int{0}},
		{name: "Argo CD", dockerfile: ui + build + "COPY --from=ui /src/dist/app /src/ui/dist/app\nARG GIT_TAG\n" +
			"RUN GIT_TAG=$GIT_TAG \\\n GOOS=$TARGETOS \\\n make argocd-all\nFROM scratch AS base\nRUN useradd app\nFROM base\nCOPY --from=build /src/dist/argocd* /usr/local/bin/\nRUN ln -s /a /b\n", copies: 1, pruned: []int{0}},
		{name: "Gitea", dockerfile: "FROM scratch AS ui\nRUN --mount=type=cache,target=/root/pnpm pnpm install\n" +
			"FROM scratch AS build\nWORKDIR ${GOPATH}/src/gitea.dev\nCOPY . .\nCOPY --from=ui /src/public/assets public/assets\n" +
			"RUN --mount=type=cache,target=\"/root/.cache/go-build\" make generate-backend\n" +
			"RUN --mount=type=bind,source=\".git/\",target=\".git/\" GOARM=${TARGETVARIANT#v} make gitea\nCOPY docker/root /tmp/local\n" +
			"RUN chmod 755 /tmp/local/bin/* /go/src/gitea.dev/gitea\nFROM scratch\nCOPY --from=build /tmp/local /\nCOPY --from=build /go/src/gitea.dev/gitea /app/\n", copies: 1, pruned: []int{0}},
		{name: "quoted flags", dockerfile: ui + build + embed + "RUN cd cmd && CGO_ENABLED=0 go build -ldflags=\"-s -w\" -o /app .\n" + final, copies: 1, pruned: []int{0}},
		{name: "producer of a producer", dockerfile: "FROM scratch AS deps\nRUN pnpm install\nFROM deps AS ui\nRUN pnpm build\n" + build + embed + goRun + final, copies: 1, pruned: []int{0, 1}},
		{name: "two copies from one producer", dockerfile: ui + build + embed + "COPY --from=ui /css ui/css\n" + goRun + final, copies: 2, pruned: []int{0}},
		{name: "producer with its own cache", dockerfile: "FROM scratch AS ui\nRUN --mount=type=cache,target=/store pnpm build\n" + build + embed + "RUN --mount=type=cache,target=/gocache go build -o /app .\n" + final, copies: 1, pruned: []int{0}},
		{name: "only one of two producers has another use", dockerfile: ui + "FROM scratch AS css\nRUN make css\n" + build + embed + "COPY --from=css /css ui/css\n" + goRun + final + "COPY --from=css /css /css\n", copies: 2, pruned: []int{0}},

		// The directory is empty here too, but something else needs the stage.
		{name: "producer also in the image", dockerfile: ui + build + embed + goRun + final + "COPY --from=ui /dist /www\n", copies: 1},
		{name: "producer is a base", dockerfile: ui + build + embed + goRun + "FROM ui\nCOPY --from=build /app /app\n", copies: 1},
		{name: "producer is an indirect base", dockerfile: ui + build + embed + goRun + "FROM ui AS mid\nFROM mid\nCOPY --from=build /app /app\n", copies: 1},
		{name: "producer is a base of a used stage", dockerfile: ui + build + embed + goRun + "FROM ui AS docs\nRUN pnpm docs\n" + final + "COPY --from=docs /docs /docs\n", copies: 1},
		{name: "producer is mounted", dockerfile: ui + build + embed + "RUN --mount=from=ui,source=/dist,target=/ui go build -o /app .\n" + final, copies: 1},
		{name: "producer shares a cache", dockerfile: "FROM scratch AS ui\nRUN --mount=type=cache,id=c,target=/a pnpm build\n" + build + embed + "RUN --mount=type=cache,id=c,target=/b go build -o /app .\n" + final, copies: 1},
		{name: "producer shares a cache by its path", dockerfile: "FROM scratch AS ui\nRUN --mount=type=cache,target=/c/ pnpm build\n" + build + embed + "RUN --mount=type=cache,target=/c go build -o /app .\n" + final, copies: 1},
		{name: "cache with a variable", dockerfile: "FROM scratch AS ui\nRUN --mount=type=cache,target=$C pnpm build\n" + build + embed + "RUN --mount=type=cache,target=/c go build -o /app .\n" + final, copies: 1},
		{name: "producer uses a cache last", dockerfile: build + "RUN --mount=type=cache,target=/c go mod download\nFROM scratch AS ui\nRUN --mount=type=cache,target=/c pnpm build\nFROM build AS app\n" + embed + goRun + "FROM scratch\nCOPY --from=app /app /app\n", copies: 1, pruned: []int{1}},
		// Without the UI stage, a walk from the end meets the reader of the cache first.
		{name: "cache for a later stage", dockerfile: "FROM scratch AS writer\nRUN --mount=type=cache,target=/c make fetch\nFROM scratch AS ui\nCOPY --from=writer /a /a\nRUN pnpm build\n" + build + embed + goRun +
			"FROM scratch AS reader\nRUN --mount=type=cache,target=/c make use\nFROM scratch\nCOPY --from=build /app /app\nCOPY --from=reader /r /r\nCOPY --from=writer /w /w\n", copies: 1, pruned: []int{1}},
		{name: "image as the source", dockerfile: build + "COPY --from=example.org/ui /dist ui/dist\n" + goRun + final, copies: 1, pruned: []int{2}},

		{name: "copy into the final stage", dockerfile: ui + "FROM scratch\nWORKDIR /src\n" + embed + goRun},
		{name: "copy into a base of the final stage", dockerfile: ui + build + embed + goRun + "FROM build\nCMD [\"/app\"]\n"},
		{name: "copy into a base of another stage", dockerfile: ui + build + embed + goRun + "FROM build AS child\nRUN cp -r /src /out\n" + final + "COPY --from=child /out /out\n"},

		{name: "tool", dockerfile: ui + build + "COPY --from=ui /bin/tool /usr/local/bin/\n" + goRun + final},
		{name: "module cache", dockerfile: ui + build + "COPY --from=ui /go/pkg/mod /go/pkg/mod\n" + goRun + final},
		{name: "whole filesystem", dockerfile: ui + build + "COPY --from=ui / /\n" + goRun + final},
		{name: "project directory", dockerfile: ui + build + "COPY --from=ui /src .\n" + goRun + final},
		{name: "directory next to the project", dockerfile: ui + build + "COPY --from=ui /src ../srcs\n" + goRun + final},
		{name: "variable project directory", dockerfile: ui + "FROM scratch AS build\nWORKDIR /src\nWORKDIR $PROJECT/src\n" + embed + goRun + final, copies: 1, pruned: []int{0}},
		{name: "only a chmod after the copy", dockerfile: ui + build + goRun + embed + "RUN chmod 755 /app\n" + final},
		{name: "variable destination", dockerfile: ui + build + "COPY --from=ui /dist $OUT\n" + goRun + final},

		{name: "several commands in quotes", dockerfile: ui + build + embed + "RUN make FLAGS=\"a && cp ui/dist/x /out\"\n" + final},
		{name: "variable copy", dockerfile: ui + build + embed + goRun + final + "COPY --from=build $DIR /www\n", copies: 1, pruned: []int{0}},
		{name: "stage is mounted", dockerfile: ui + build + embed + goRun + final + "RUN --mount=from=build,target=/b cp /b/app /app2\n", copies: 1, pruned: []int{0}},

		{name: "no build after the copy", dockerfile: ui + build + goRun + embed + final},
		{name: "command reads the tree", dockerfile: ui + build + embed + "RUN cp ui/dist/* /out/ && go build -o /app .\n" + final},
		{name: "command in another RUN", dockerfile: ui + build + embed + goRun + "RUN ls ui/dist\n" + final},
		{name: "conditional copy", dockerfile: ui + build + embed + "RUN if [ -d ui/dist/plugins ]; then cp -r ui/dist/plugins /out; fi\n" + goRun + final},
		{name: "test", dockerfile: ui + build + embed + "RUN test -f ui/dist/x && go build -o /app .\n" + final},
		{name: "ignored failure", dockerfile: ui + build + embed + "RUN go build -o /app . || true\n" + final},
		{name: "background build", dockerfile: ui + build + embed + "RUN go build -o /app . & wait\n" + final},
		{name: "failure of an earlier command", dockerfile: ui + build + embed + "RUN go build -o /out/a ./a; go build -o /out/b ./b\n" + final},
		{name: "generator", dockerfile: ui + build + embed + "RUN go generate ./... && go build -o /app .\n" + final},
		{name: "script", dockerfile: ui + build + embed + "RUN ./build.sh\n" + final},
		{name: "Rust build", dockerfile: ui + build + embed + "RUN cargo build --release\n" + final},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := parseStages(t, tc.dockerfile)
			plan, err := r.PlanGraph("")
			if err != nil {
				t.Fatal(err)
			}
			pruned, copies, err := omitCopies(r, "", plan, func(string) bool { return false })
			if err != nil {
				t.Fatal(err)
			}
			var gone []int
			for _, idx := range plan.Order {
				if !slices.Contains(pruned.Order, idx) {
					gone = append(gone, idx)
				}
			}
			if !slices.Equal(pruned.Order, slices.DeleteFunc(slices.Clone(plan.Order), func(idx int) bool { return slices.Contains(gone, idx) })) {
				t.Errorf("stages %v in another order than %v", pruned.Order, plan.Order)
			}
			if len(copies) != tc.copies || !slices.Equal(gone, tc.pruned) {
				t.Errorf("omitCopies leaves out %v and the stages %v, want %d copies and the stages %v", copies, gone, tc.copies, tc.pruned)
			}
		})
	}
}

func parseStages(t *testing.T, dockerfile string) *recipe.Recipe {
	t.Helper()
	if !strings.HasPrefix(dockerfile, "FROM ") {
		dockerfile = "FROM scratch AS build\n" + dockerfile
	}
	r, err := recipe.Parse(strings.NewReader(dockerfile))
	if err != nil {
		t.Fatal(err)
	}
	return r
}
