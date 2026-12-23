package recipe_test

import (
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/Visorian/bomscan/engine/internal/recipe"

	"github.com/moby/buildkit/frontend/dockerfile/instructions"
)

func planOrder(r *recipe.Recipe, target string) ([]int, error) {
	plan, err := r.PlanGraph(target)
	if err != nil {
		return nil, err
	}
	return plan.Order, nil
}

func TestPlanIncludesStageMountAndExcludesDevelopment(t *testing.T) {
	dockerfile := `ARG BASE=example.invalid/runtime
FROM ${BASE} AS manifests
WORKDIR /app
COPY package.json ./
FROM manifests AS runtime-dependencies
RUN --mount=type=cache,id=packages,target=/root/.cache,sharing=locked install-runtime
FROM manifests AS builder
RUN build
RUN --mount=type=bind,from=runtime-dependencies,source=/app/node_modules,target=/runtime/node_modules ["record", "/runtime/node_modules"]
FROM builder AS development
RUN fail-if-reached
FROM ${BASE} AS production
COPY --from=builder --chown=10001:10001 /app/dist /app/dist
USER 10001:10001
ENTRYPOINT ["runtime", "--no-install"]
CMD ["/app/dist/index.js"]
`
	parsed, err := recipe.Parse(strings.NewReader(dockerfile))
	if err != nil {
		t.Fatal(err)
	}
	order, err := planOrder(parsed, "production")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(order, []int{0, 1, 2, 4}) {
		t.Fatalf("build order = %v", order)
	}
	command, ok := parsed.Stages[2].Commands[1].(*instructions.RunCommand)
	if !ok {
		t.Fatal("stage verification is not a RUN command")
	}
	if command.PrependShell {
		t.Fatal("JSON RUN acquired a shell")
	}
	mount := instructions.GetMounts(command)[0]
	if mount.Type != instructions.MountTypeBind || !mount.ReadOnly || mount.From != "runtime-dependencies" {
		t.Fatalf("stage bind mount = %+v", mount)
	}
}

func TestUnsupportedSemanticsFailWithSourceLine(t *testing.T) {
	for _, command := range []string{
		"ADD https://github.com/example/tool.git#v1 /src",
		"ADD git@github.com:example/tool.git /src",
		"ADD --keep-git-dir=true source /app",
		"COPY --link --chown=app:app source /app",
		"COPY --chmod=888 source /app",
		"COPY --chmod=10000 source /app",
		"COPY --from=$STAGE /app /app",
		"COPY --from=2 /app /app",
		"COPY --from=Not/An/Image /app /app",
		"RUN --network=none command",
		"RUN --mount=type=secret,id=token,required command",
		"RUN --mount=type=cache,from=earlier,target=/cache command",
		"RUN --mount=type=tmpfs,target=/ command",
		"USER invalid:group:extra",
		"ONBUILD RUN --network=none command",
	} {
		t.Run(command, func(t *testing.T) {
			_, err := recipe.Parse(strings.NewReader("FROM scratch AS earlier\nFROM scratch AS production\n" + command + "\n"))
			if err == nil || !strings.Contains(err.Error(), "Dockerfile:3:") {
				t.Fatalf("expected source-located rejection, got %v", err)
			}
		})
	}
}

func TestGitSourceErrorHidesCredentials(t *testing.T) {
	for _, source := range []string{"https://secret@example.com/a.git", "https://user:secret@example.com/a.git", "ssh://secret@example.com/a"} {
		if _, err := recipe.Parse(strings.NewReader("FROM scratch\nADD " + source + " /\n")); err == nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("%s: %v", source, err)
		}
	}
}

func TestLinkedCopyWithOctalMode(t *testing.T) {
	if _, err := recipe.Parse(strings.NewReader("FROM scratch\nCOPY --link --chmod=755 --chown=1000:1000 tool /bin/\n")); err != nil {
		t.Fatal(err)
	}
}

func TestCopyModeDistinguishesZeroAndSpecialBits(t *testing.T) {
	for value, want := range map[string]os.FileMode{
		"0": 0, "07751": 0751 | os.ModeSetuid | os.ModeSetgid | os.ModeSticky,
	} {
		mode, err := recipe.CopyMode(value)
		if err != nil || mode == nil || *mode != want {
			t.Errorf("COPY --chmod=%s returned %v, %v, want %s", value, mode, err, want)
		}
	}
}

func TestNamedUsersAndRuntimeHealthchecks(t *testing.T) {
	dockerfile := `FROM scratch AS development
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 CMD false
FROM scratch AS production
MAINTAINER Example Team <team@example.invalid>
COPY --chown=bun:bun source /app/
USER bun
HEALTHCHECK --interval=30s CMD ["false"]
`
	parsed, err := recipe.Parse(strings.NewReader(dockerfile))
	if err != nil {
		t.Fatal(err)
	}
	order, err := planOrder(parsed, "production")
	if err != nil || !reflect.DeepEqual(order, []int{1}) {
		t.Fatalf("production plan = %v, %v", order, err)
	}
	for _, metadata := range []string{
		"MAINTAINER",
		"MAINTAINER --flag example",
		"HEALTHCHECK --interval=invalid CMD false",
		"HEALTHCHECK --unknown=30s CMD false",
		"HEALTHCHECK not-a-command",
	} {
		if _, err := recipe.Parse(strings.NewReader("FROM scratch\n" + metadata + "\n")); err == nil {
			t.Fatalf("accepted invalid runtime metadata: %s", metadata)
		}
	}
}

func TestStopSignalMetadataValidation(t *testing.T) {
	dockerfile := `FROM scratch AS base
ARG STOP_SIG=SIGTERM
STOPSIGNAL SIGTERM
STOPSIGNAL "SIGTERM"
STOPSIGNAL 'SIGINT'
STOPSIGNAL TERM
STOPSIGNAL sigint
STOPSIGNAL 15
STOPSIGNAL 015
STOPSIGNAL SIGRTMIN+3
STOPSIGNAL RTMAX-1
STOPSIGNAL $STOP_SIG
STOPSIGNAL "$STOP_SIG"
`
	if _, err := recipe.Parse(strings.NewReader(dockerfile)); err != nil {
		t.Fatalf("rejected valid STOPSIGNAL instructions: %v", err)
	}
	for _, line := range []string{
		"STOPSIGNAL",
		"STOPSIGNAL --flag SIGTERM",
		"STOPSIGNAL SIGTERM SIGKILL",
		`STOPSIGNAL ""`,
		"STOPSIGNAL 0",
		"STOPSIGNAL 65",
		"STOPSIGNAL -1",
		"STOPSIGNAL +15",
		"STOPSIGNAL SIG",
		"STOPSIGNAL SIGNOPE",
		"STOPSIGNAL SIGRTMIN+01",
		"STOPSIGNAL RTMAX-014",
		"STOPSIGNAL RTMIN+16",
		"STOPSIGNAL RTMAX-15",
	} {
		t.Run(line, func(t *testing.T) {
			if _, err := recipe.Parse(strings.NewReader("FROM scratch\n" + line + "\n")); err == nil {
				t.Fatalf("accepted invalid STOPSIGNAL: %s", line)
			}
		})
	}
}

func TestInvalidStageDependenciesFailBeforePlanning(t *testing.T) {
	for _, dockerfile := range []string{
		"FROM scratch AS production\nCOPY --from=later /app /app\nFROM scratch AS later\n",
		"FROM scratch AS production\nCOPY --from=production /app /app\n",
		"FROM scratch AS same\nFROM scratch AS same\n",
	} {
		if _, err := recipe.Parse(strings.NewReader(dockerfile)); err == nil {
			t.Fatalf("accepted invalid stage graph: %s", dockerfile)
		}
	}
}

func TestIgnoreReincludedFileInsideExcludedDirectory(t *testing.T) {
	matcher, err := recipe.ReadIgnore(strings.NewReader(".git\n**/node_modules\noutput\n!output/runtime.json\n"))
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{
		".git/config":                   true,
		"apps/portal/node_modules/a.js": true,
		"output/build.log":              true,
		"output/runtime.json":           false,
		"apps/portal/index.ts":          false,
	} {
		got, err := matcher.MatchesOrParentMatches(name)
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("excluded(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestFromResolvesOnlyEarlierStages(t *testing.T) {
	dockerfile := `FROM alpine AS alpine
FROM node AS builder
FROM alpine AS production
FROM scratch AS node
`
	parsed, err := recipe.Parse(strings.NewReader(dockerfile))
	if err != nil {
		t.Fatal(err)
	}
	for target, want := range map[string][]int{"alpine": {0}, "builder": {1}, "production": {0, 2}} {
		order, err := planOrder(parsed, target)
		if err != nil || !reflect.DeepEqual(order, want) {
			t.Fatalf("plan %s = %v, %v; want %v", target, order, err, want)
		}
	}
	for index, want := range []bool{false, false, true, false} {
		if _, found := parsed.BaseStage(index); found != want {
			t.Errorf("stage %d base resolves to a stage: %v, want %v", index, found, want)
		}
	}
}

func TestPlanGraphTracksDirectDependenciesAndOmitsUnreachable(t *testing.T) {
	dockerfile := `FROM scratch AS base
FROM base AS left
FROM scratch AS right
FROM scratch AS unused
RUN fail
FROM left AS consumer
COPY --from=right /a /a
RUN --mount=type=bind,from=base,source=/b,target=/b echo ok
`
	parsed, err := recipe.Parse(strings.NewReader(dockerfile))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := parsed.PlanGraph("consumer")
	if err != nil {
		t.Fatal(err)
	}
	wantOrder := []int{0, 1, 2, 4}
	if !reflect.DeepEqual(plan.Order, wantOrder) {
		t.Fatalf("order = %v, want %v", plan.Order, wantOrder)
	}
	if _, unreachable := plan.Dependencies[3]; unreachable {
		t.Fatalf("unreachable stage 3 present in dependencies: %v", plan.Dependencies)
	}
	wantDeps := map[int][]int{
		0: nil,
		1: {0},
		2: nil,
		4: {1, 2, 0},
	}
	if !reflect.DeepEqual(plan.Dependencies, wantDeps) {
		t.Fatalf("dependencies = %v, want %v", plan.Dependencies, wantDeps)
	}
}

func TestImageSourcesArePlannedAfterDeclaredStages(t *testing.T) {
	parsed, err := recipe.Parse(strings.NewReader(`FROM alpine AS builder
COPY --from=ghcr.io/example/tool:1 /tool /bin/
RUN --mount=from=alpine,target=/image true
FROM scratch AS production
COPY --from=builder /bin/tool /tool
COPY --from=ghcr.io/example/tool:1 /license /license
`))
	if err != nil {
		t.Fatal(err)
	}
	// Both images follow the two declared stages, but build before what reads them.
	for target, want := range map[string][]int{"": {2, 3, 0, 1}, "production": {2, 3, 0, 1}, "builder": {2, 3, 0}} {
		order, err := planOrder(parsed, target)
		if err != nil || !reflect.DeepEqual(order, want) {
			t.Fatalf("plan %q = %v, %v; want %v", target, order, err, want)
		}
	}
	if image := parsed.Stages[2]; image.BaseName != "ghcr.io/example/tool:1" || len(image.Commands) != 0 {
		t.Fatalf("image source = %+v", image)
	}
	for _, target := range []string{"alpine", "2"} {
		if _, err := parsed.PlanGraph(target); err == nil {
			t.Errorf("target %q selected an image that is only a source", target)
		}
	}
}
