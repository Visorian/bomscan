package build

import (
	"reflect"
	"strings"
	"testing"

	"github.com/Visorian/bomscan/engine/internal/recipe"
	"github.com/Visorian/bomscan/engine/internal/shim"
)

func TestSliceDisablesGoStubOnLaterSameStageOrInheritedRun(t *testing.T) {
	// Same-stage execution of a built tool must disable stubbing for the earlier RUN
	// while still permitting stubbing for the final RUN when safe.
	df := `FROM scratch AS builder
RUN go build -o /out/tool ./cmd/tool
RUN /out/tool generate
RUN go build -o /out/app ./cmd/app
FROM scratch AS production
COPY --from=builder /out/app /app
`
	r, err := recipe.Parse(strings.NewReader(df))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := r.PlanGraph("production")
	if err != nil {
		t.Fatal(err)
	}
	a := analyzeSlice(r, plan, false, false)
	if a.cmdAllowGoStub[0][0] {
		t.Fatal("earlier RUN in builder stage must NOT allow Go stub when later RUNs exist in the same stage")
	}
	if a.cmdAllowGoStub[0][1] {
		t.Fatal("middle RUN in builder stage must NOT allow Go stub when a later RUN exists")
	}
	if !a.cmdAllowGoStub[0][2] {
		t.Fatal("final RUN in builder stage should allow Go stub when production has no RUN")
	}

	// FROM inheritance with a downstream RUN must disable Go stubbing in the parent stage.
	dfInherit := `FROM scratch AS builder
RUN go build -o /out/tool ./cmd/tool
FROM builder AS derived
RUN /out/tool --version
`
	r2, err := recipe.Parse(strings.NewReader(dfInherit))
	if err != nil {
		t.Fatal(err)
	}
	plan2, err := r2.PlanGraph("derived")
	if err != nil {
		t.Fatal(err)
	}
	a2 := analyzeSlice(r2, plan2, false, false)
	if a2.cmdAllowGoStub[0][0] {
		t.Fatal("parent stage inherited via FROM by a stage with RUN must NOT allow Go stub")
	}

	// Indirect invocation (make/protoc/sh) after COPY --from must disable Go stubbing.
	dfIndirect := `FROM scratch AS builder
RUN go build -o /go/bin/protoc-gen-foo ./cmd/gen
FROM scratch AS gen
COPY --from=builder /go/bin/ /usr/local/bin/
RUN protoc --foo_out=. api.proto
`
	r3, err := recipe.Parse(strings.NewReader(dfIndirect))
	if err != nil {
		t.Fatal(err)
	}
	plan3, err := r3.PlanGraph("gen")
	if err != nil {
		t.Fatal(err)
	}
	a3 := analyzeSlice(r3, plan3, false, false)
	if a3.cmdAllowGoStub[0][0] {
		t.Fatal("builder consumed by COPY --from before arbitrary RUN (protoc) must NOT allow Go stub")
	}

	// Safe package-manager-only RUN after COPY --from (like Mailpit's apk add tzdata) stays stubbable.
	dfSafe := `FROM scratch AS builder
RUN go build -o /mailpit .
FROM scratch AS final
COPY --from=builder /mailpit /mailpit
RUN apk upgrade --no-cache && apk add --no-cache tzdata
`
	r4, err := recipe.Parse(strings.NewReader(dfSafe))
	if err != nil {
		t.Fatal(err)
	}
	plan4, err := r4.PlanGraph("final")
	if err != nil {
		t.Fatal(err)
	}
	a4 := analyzeSlice(r4, plan4, false, false)
	if !a4.cmdAllowGoStub[0][0] {
		t.Fatal("builder consumed before pure apk RUN should still allow Go stub")
	}

	// Multi-hop chains (COPY->FROM->RUN, COPY->COPY->RUN, COPY->RUN --mount=from) must all disable stubbing.
	for name, chainDF := range map[string]string{
		"copy-then-from-then-run": `FROM scratch AS builder
RUN go build -o /app .
FROM scratch AS runtime
COPY --from=builder /app /app
FROM runtime AS final
RUN /app --check
`,
		"copy-chain-to-run": `FROM scratch AS builder
RUN go build -o /app .
FROM scratch AS collect
COPY --from=builder /app /app
FROM scratch AS final
COPY --from=collect /app /app
RUN /app --check
`,
		"copy-then-mount-from": `FROM scratch AS builder
RUN go build -o /app .
FROM scratch AS collect
COPY --from=builder /app /app
FROM scratch AS final
RUN --mount=from=collect,source=/app,target=/tmp/app /tmp/app --check
`,
	} {
		t.Run(name, func(t *testing.T) {
			rc, err := recipe.Parse(strings.NewReader(chainDF))
			if err != nil {
				t.Fatal(err)
			}
			pl, err := rc.PlanGraph("final")
			if err != nil {
				t.Fatal(err)
			}
			an := analyzeSlice(rc, pl, false, false)
			if an.cmdAllowGoStub[0][0] {
				t.Fatalf("%s: transitive downstream consumer must disable Go stub", name)
			}
		})
	}
}

func TestSliceNeverSkipsUserCreationOrChmod(t *testing.T) {
	// adduser followed by USER + WORKDIR must NEVER be skipped.
	dfUser := `FROM scratch AS final
RUN adduser -D app
USER app
WORKDIR /home/app/data
`
	r, err := recipe.Parse(strings.NewReader(dfUser))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := r.PlanGraph("final")
	if err != nil {
		t.Fatal(err)
	}
	a := analyzeSlice(r, plan, false, false)
	if a.skipCmd[0][0] {
		t.Fatal("adduser RUN must NEVER be skipped (breaks USER + WORKDIR)")
	}

	// Trailing chmod +x must NEVER be skipped (exec bit matters for binary/ELF handling).
	dfChmod := `FROM scratch AS final
RUN chmod +x /usr/local/bin/tool
`
	r2, err := recipe.Parse(strings.NewReader(dfChmod))
	if err != nil {
		t.Fatal(err)
	}
	plan2, err := r2.PlanGraph("final")
	if err != nil {
		t.Fatal(err)
	}
	a2 := analyzeSlice(r2, plan2, false, false)
	if a2.skipCmd[0][0] {
		t.Fatal("chmod +x must NEVER be skipped")
	}

	// Trailing pure chown with no downstream RUN is still safely skipped.
	dfChown := `FROM scratch AS final
RUN chown -R 1001:1001 /app
`
	r3, err := recipe.Parse(strings.NewReader(dfChown))
	if err != nil {
		t.Fatal(err)
	}
	plan3, err := r3.PlanGraph("final")
	if err != nil {
		t.Fatal(err)
	}
	a3 := analyzeSlice(r3, plan3, false, false)
	if !a3.skipCmd[0][0] {
		t.Fatal("trailing pure chown with no downstream RUN should be skipped")
	}
}

func TestSliceCargoUses(t *testing.T) {
	const binary = "/src/target/release/app"
	const final = "FROM scratch\nCOPY --from=builder " + binary + " /app\n"
	copied := &shim.CargoUses{Copies: []string{binary}}
	for _, tc := range []struct {
		name, dockerfile string
		strict, noShims  bool
		want             *shim.CargoUses
	}{
		{name: "copied binary", dockerfile: "RUN cargo build --release\n" + final, want: copied},
		{name: "setup in the same RUN", dockerfile: "RUN apk add musl-dev && cd /src && RUSTFLAGS=-g cargo build --release\n" + final, want: copied},
		{name: "setup in an earlier RUN", dockerfile: "RUN ./configure\nRUN cargo build --release\n" + final, want: copied},
		{name: "RUN that cannot see the binary", dockerfile: "RUN cargo build --release\nFROM scratch\nRUN apk add tzdata\nCOPY --from=builder " + binary + " /app\nRUN chown 1000 /app\n", want: copied},
		{name: "every copy counts", dockerfile: "RUN cargo build --release\nFROM builder AS mid\nFROM scratch\nCOPY --from=mid " + binary + " /src/assets/ /srv/\nCOPY --from=0 " + binary + " /app\n",
			want: &shim.CargoUses{Copies: []string{"/src/assets", binary}}},
		{name: "final stage", dockerfile: "RUN cargo build --release\n", want: &shim.CargoUses{Shipped: true}},
		{name: "base of the final stage", dockerfile: "RUN cargo build --release\nFROM builder\nCMD [\"app\"]\n", want: &shim.CargoUses{Shipped: true}},
		{name: "local install", dockerfile: "RUN cargo install --path .\n" + final, want: copied},
		{name: "local install in a subdirectory", dockerfile: "RUN cargo install --locked --path=./crates/app\n" + final, want: copied},

		{name: "strict install", dockerfile: "RUN cargo install --path .\n" + final, strict: true},
		{name: "install without shims", dockerfile: "RUN cargo install --path .\n" + final, noShims: true},
		{name: "registry install", dockerfile: "RUN cargo install app\n" + final},
		{name: "Git install", dockerfile: "RUN cargo install --git https://example.org/app\n" + final},
		{name: "later command runs the installed binary", dockerfile: "RUN cargo install --path . && app --version\n" + final},
		{name: "later RUN after an install", dockerfile: "RUN cargo install --path .\nRUN app --version\n" + final},
		{name: "RUN in a consumer of an install", dockerfile: "RUN cargo install --path .\n" + final + "RUN /app --version\n"},
		{name: "strict", dockerfile: "RUN cargo build --release\n" + final, strict: true},
		{name: "no shims", dockerfile: "RUN cargo build --release\n" + final, noShims: true},
		{name: "later command runs the binary", dockerfile: "RUN cargo build --release && target/release/app --version\n" + final},
		{name: "later command copies output", dockerfile: "RUN cargo build --release; cp target/release/*.so /out\n" + final},
		{name: "piped build", dockerfile: "RUN cargo build --release 2>&1 | tee log\n" + final},
		{name: "background build", dockerfile: "RUN cargo build --release & wait\n" + final},
		{name: "script before the build", dockerfile: "RUN ./generate.sh && cargo build --release\n" + final},
		{name: "build inside a script", dockerfile: "RUN ./build.sh\n" + final},
		{name: "here-document", dockerfile: "RUN <<EOF\ncargo build --release\nEOF\n" + final},
		{name: "later RUN in the stage", dockerfile: "RUN cargo build --release\nRUN cp target/release/app /app\n" + final},
		{name: "RUN in a consumer", dockerfile: "RUN cargo build --release\n" + final + "RUN /app --version\n"},
		// Unlike a Go stub, a Cargo stub cannot turn into the real binary when it runs.
		{name: "binary named like a package command", dockerfile: "RUN cargo build --release\nFROM scratch\nCOPY --from=builder " + binary + " /usr/local/bin/install\nRUN /usr/local/bin/install\n"},
		{name: "project script named like a package command", dockerfile: "RUN ./install && cargo build --release\n" + final},
		{name: "RUN that mounts the stage", dockerfile: "RUN cargo build --release\nFROM scratch\nRUN --mount=from=builder,target=/b /b/src/target/release/app\n"},
		{name: "wildcard copy", dockerfile: "RUN cargo build --release\nFROM scratch\nCOPY --from=builder /src/target/release/a* /\n"},
		{name: "variable copy", dockerfile: "RUN cargo build --release\nFROM scratch\nARG DIR=/src\nCOPY --from=builder $DIR/target/release/app /\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := recipe.Parse(strings.NewReader("FROM scratch AS builder\n" + tc.dockerfile))
			if err != nil {
				t.Fatal(err)
			}
			plan, err := r.PlanGraph("")
			if err != nil {
				t.Fatal(err)
			}
			var got *shim.CargoUses
			for _, uses := range analyzeSlice(r, plan, tc.strict, tc.noShims).cargoUses[0] {
				if uses != nil {
					got = uses
				}
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("Cargo stub uses = %+v, want %+v", got, tc.want)
			}
		})
	}
}
