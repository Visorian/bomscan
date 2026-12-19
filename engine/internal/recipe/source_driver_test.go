package recipe

import (
	"slices"
	"strings"
	"testing"
)

const conditionalDockerfile = `FROM golang AS build
ARG TARGETARCH
WORKDIR /src
COPY . .
ENV CGO_ENABLED=0
RUN if [ ! -f cli-$TARGETARCH ] ; then \
    go run tools/make.go -no-gui build cli ; \
    mv cli cli-$TARGETARCH ; \
    fi
FROM alpine
ARG TARGETARCH
VOLUME ["/data"]
RUN apk add --no-cache ca-certificates
COPY --from=build /src/cli-$TARGETARCH /bin/cli
COPY --from=build /src/scripts/start.sh /bin/entry.sh
RUN chmod 755 /bin/entry.sh
ENTRYPOINT ["/bin/entry.sh", "/bin/cli"]`

const buildDriver = `package main
import ("flag"; "strings")
type app struct { name, binaryName string; inputs []string }
var commands = map[string]app{
 "cli": {name:"cli", binaryName:"cli", inputs:[]string{"example.org/apps/cmd/cli"}},
}
func main() {
 var headless bool
 flag.BoolVar(&headless,"no-gui",false,"disable UI")
 flag.Parse()
 var opts []string
 if headless { opts = []string{"headless"} }
 build(commands[flag.Arg(1)],opts)
}
func build(target app,opts []string) {
 argv := []string{"build"}
 argv = parameters(argv,opts,target.inputs...)
}
func parameters(argv []string,opts []string,pkgs ...string) []string {
 argv = append(argv,"-tags",strings.Join(opts," "))
 return append(argv,pkgs...)
}`

func TestConditionalGoDriver(t *testing.T) {
	h := inspectHints(t, conditionalDockerfile)
	if h.GoDriver == nil || h.GoDriver.Source != "tools/make.go" || h.GoDriver.Prebuilt != "cli-amd64" || h.Runtime != nil {
		t.Fatalf("expected conditional build inputs, got %+v", h)
	}
	files := map[string]string{"tools/make.go": buildDriver, "go.mod": "module example.org/apps\n"}
	h, err := InspectSourceFiles(strings.NewReader(conditionalDockerfile), "", files)
	if err != nil {
		t.Fatal(err)
	}
	rt := h.Runtime
	if h.GoEntry != "./cmd/cli" || rt == nil || !rt.InventoryOnly || !rt.ImplicitOutput || !rt.Context || rt.Binary != "/bin/cli" || !slices.Equal(rt.BuildArgs, []string{"build", "-tags", "headless", "-o", "cli", "./cmd/cli"}) || !slices.Equal(rt.Files, []ScriptCopy{{Source: "scripts/start.sh", Path: "/bin/entry.sh"}}) {
		t.Fatalf("unexpected hints %+v runtime %+v", h, rt)
	}
	files["cli-amd64"] = ""
	h, err = InspectSourceFiles(strings.NewReader(conditionalDockerfile), "", files)
	if err != nil || h.Runtime != nil {
		t.Fatalf("selected a build despite prebuilt input: %+v %v", h, err)
	}
}

func TestConditionalDriverRejectsAmbiguousInputs(t *testing.T) {
	for _, tc := range []struct{ from, to string }{
		{"mv cli cli-", "mv other cli-"},
		{"ARG TARGETARCH\n", ""},
		{"mv cli cli-", "mv cli changed-"},
		{"tools/make.go", "../make.go"},
		{"-no-gui", "-flag -extra"},
		{"[ ! -f", "[ -f"},
		{"CGO_ENABLED=0", "CGO_ENABLED=1"},
		{"/data", "/bin"},
		{"/bin/entry.sh\nRUN", "/bin/other.sh\nRUN"},
	} {
		if h := inspectHints(t, strings.Replace(conditionalDockerfile, tc.from, tc.to, 1)); h.GoDriver != nil || h.Runtime != nil {
			t.Errorf("accepted conditional step %s", tc.to)
		}
	}
	for _, tc := range []struct{ from, to string }{
		{"no-gui", "other"},
		{"if headless", "if other"},
		{"-tags", "-ldflags"},
		{`[]string{"headless"}`, `[]string{flag.Arg(1)}`},
		{"example.org/apps/cmd/cli", "example.org/other/cmd/cli"},
		{`binaryName:"cli"`, `binaryName:"other"`},
		{`"example.org/apps/cmd/cli"`, `"example.org/apps/cmd/cli","example.org/apps/cmd/another"`},
		{"target.inputs...", "target.other..."},
		{`[]string{"build"}`, `[]string{"install"}`},
		{"return append(argv,pkgs...)", "return argv"},
	} {
		h, err := InspectSourceFiles(strings.NewReader(conditionalDockerfile), "", map[string]string{"go.mod": "module example.org/apps", "tools/make.go": strings.Replace(buildDriver, tc.from, tc.to, 1)})
		if err != nil || h.Runtime != nil {
			t.Errorf("accepted ambiguous driver %q: %+v %v", tc.to, h, err)
		}
	}
}
