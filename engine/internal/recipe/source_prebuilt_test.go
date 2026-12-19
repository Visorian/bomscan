package recipe

import (
	"reflect"
	"testing"
)

func TestDirectExecutable(t *testing.T) {
	for _, tc := range []struct{ file, source, binary string }{
		{`FROM gcr.io/distroless/static:latest
ARG binary=./bin/manager
COPY ${binary} manager
ENTRYPOINT ["/manager"]`, "bin/manager", "/manager"},
		{`FROM scratch
ARG TARGETPLATFORM
COPY release/$TARGETPLATFORM/serve /bin/serve
ENTRYPOINT ["/bin/serve", "--http"]`, "release/linux/amd64/serve", "/bin/serve"},
	} {
		got := inspectHints(t, tc.file).Runtime
		if got == nil || got.Prebuilt != tc.source || got.Binary != tc.binary {
			t.Errorf("got %+v for %s", got, tc.file)
		}
	}
}

func TestDirectExecutableWithContext(t *testing.T) {
	rt := inspectHints(t, `FROM gcr.io/distroless/static-debian12:nonroot
ARG TARGETOS
ARG TARGETARCH
ARG COMMAND
ENV PRODUCT=$COMMAND
COPY dist/$TARGETOS/$TARGETARCH/$COMMAND /
COPY LICENSE /usr/share/doc/$PRODUCT/notice
ENTRYPOINT ["/tool"]`).Runtime
	want := []ScriptCopy{{Source: "LICENSE", Path: "/usr/share/doc/tool/notice"}}
	if rt == nil || rt.Binary != "/tool" || rt.Prebuilt != "dist/linux/amd64/tool" || !reflect.DeepEqual(rt.Files, want) {
		t.Fatalf("got %+v", rt)
	}
}

func TestRefuseAmbiguousDirectCopies(t *testing.T) {
	for _, line := range []string{
		"COPY bin/foo /other", "COPY bin/foo ../foo", "COPY ../foo /foo", "COPY bin/* /foo",
		"COPY --chmod=644 bin/foo /foo", "COPY bin/foo /foo\nRUN rm /foo", "COPY bin/foo /foo\nCOPY other /foo",
		"COPY bin/foo /foo\nCOPY data /foo/config", "COPY bin/foo /foo\nCOPY data /../bad",
		"COPY bin/$NAME /", "ARG NAME\nCOPY $NAME /foo", "COPY bin/$TARGETARCH/foo /foo",
		"WORKDIR /app\nCOPY bin/foo foo",
	} {
		if rt := inspectHints(t, "FROM scratch\n"+line+"\nENTRYPOINT [\"/foo\"]").Runtime; rt != nil {
			t.Errorf("accepted %q as %+v", line, rt)
		}
	}
}
