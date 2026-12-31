package build

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Visorian/bomscan/engine/internal/recipe"
	"github.com/Visorian/bomscan/engine/internal/shim"
)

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
	taken := func(sources ...string) *shim.CargoUses {
		return &shim.CargoUses{Copies: append([]string{binary}, sources...)}
	}
	named := func(sources ...string) *shim.CargoUses {
		return &shim.CargoUses{Copies: slices.Sorted(slices.Values(append(sources, binary))), Shipped: true}
	}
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

		{name: "toolchain", dockerfile: "RUN cargo +nightly build --release\n" + final, want: copied},
		{name: "cargo chef", dockerfile: "RUN cargo chef cook --release --recipe-path recipe.json\nRUN true\n" + final, want: copied},
		{name: "xx", dockerfile: "RUN xx-cargo build --release --target-dir ./target && xx-verify target/release/app && cp target/release/app /app\n" + final, want: taken("target/release/app")},
		{name: "xx triple", dockerfile: "RUN xx-cargo build --release && cp target/$(xx-cargo --print-target-triple)/release/app target/release/app\n" + final, want: taken("target/*/release/app")},

		{name: "strict", dockerfile: "RUN cargo build --release\n" + final, strict: true},
		{name: "no shims", dockerfile: "RUN cargo build --release\n" + final, noShims: true},
		{name: "RUN without Cargo", dockerfile: "RUN ./build.sh\n" + final},
		{name: "wildcard copy", dockerfile: "RUN cargo build --release\nFROM scratch\nCOPY --from=builder /src/target/release/a* /\n", want: &shim.CargoUses{Copies: []string{"/src/target/release/a*"}}},
		{name: "variable in a copy", dockerfile: "RUN cargo build --release\nFROM scratch\nARG T\nCOPY --from=builder /src/target/${T}/app /\n", want: &shim.CargoUses{Copies: []string{"/src/target/*/app"}}},
		{name: "variable copy", dockerfile: "RUN cargo build --release\nFROM scratch\nARG DIR=/src\nCOPY --from=builder $DIR/target/release/app /\n", want: &shim.CargoUses{Shipped: true}},
		{name: "whole stage", dockerfile: "RUN cargo build --release\nFROM scratch\nCOPY --from=builder / /\n", want: &shim.CargoUses{Shipped: true}},

		{name: "unknown command", dockerfile: "RUN cargo build --release && ./check.sh\n" + final, want: named()},
		{name: "unknown command in a pipe", dockerfile: "RUN cargo build --release && ls | tee log\n" + final, want: named("log")},
		{name: "unknown command in a substitution", dockerfile: "RUN cargo build --release && echo \"$(cat notes)\"\n" + final, want: named("notes")},
		{name: "unknown command in backticks", dockerfile: "RUN cargo build --release && echo `cat notes`\n" + final, want: named("notes")},
		{name: "search for build output", dockerfile: "RUN cargo build --release && find target/release/build -name '*.so' -exec cp {} dist/ \\;\n" + final,
			want: named("*.so", "cp", "dist", "target/release/build", "{}")},
		{name: "search from the project", dockerfile: "RUN cargo build --release\nRUN find . -type f\n" + final, want: named(".", "f")},
		{name: "list of build output", dockerfile: "RUN cargo build --release && ls target/release && ls target/release/build/*/out/*.so | xargs cp -t /out\n" + final,
			want: named("/out", "cp", "target/release/build/*/out/*.so")},
		{name: "loop over build output", dockerfile: "RUN cargo build --release && for f in target/release/build/*/out; do cp $f/x.so /out; done\n" + final,
			want: named("/out", "cp", "f", "in", "target/release/build/*/out")},
		{name: "unknown source", dockerfile: "RUN cargo build --release && cp $FILE /app\n" + final, want: &shim.CargoUses{Copies: []string{"*", binary}, Shipped: true}},
		{name: "source outside of the project", dockerfile: "RUN cargo build --release && cp ../notes /app\n" + final, want: &shim.CargoUses{Copies: []string{"../notes", binary}, Shipped: true}},
		{name: "option for the destination", dockerfile: "RUN cargo build --release && cp -t /out notes\n" + final, want: named("/out", "notes")},
		{name: "options of install", dockerfile: "RUN cargo build --release && install -Dm755 -o root -m 0755 a b /out/\n" + final, want: taken("a", "b")},
		{name: "directory", dockerfile: "RUN cargo build --release && cd crates/app && cp notes /app && cd /srv && cp log /log\n" + final, want: &shim.CargoUses{Copies: []string{binary, "/srv/log", "crates/app/notes"}}},
		{name: "unknown directory", dockerfile: "RUN cargo build --release && cd $DIR && cp notes /app\n" + final, want: &shim.CargoUses{Copies: []string{"*/notes", binary}, Shipped: true}},
		{name: "directory above an unknown one", dockerfile: "RUN cargo build --release && cd $DIR && cd .. && cp notes /app\n" + final, want: &shim.CargoUses{Copies: []string{"*/notes", binary}, Shipped: true}},
		{name: "source above an unknown directory", dockerfile: "RUN cargo build --release && cp $DIR/../notes /app\n" + final, want: &shim.CargoUses{Copies: []string{"*", binary}, Shipped: true}},
		{name: "later RUN", dockerfile: "RUN cargo build --release\nRUN set -e; \\\n  cp \"target/release/app\" /app\n" + final, want: taken("target/release/app")},
		{name: "later heredoc", dockerfile: "RUN cargo build --release\nRUN <<EOF\ncp target/release/*.so /out || true\nEOF\n" + final, want: taken("target/release/*.so")},
		{name: "RUN in a stage built from this one", dockerfile: "RUN cargo build --release\nFROM builder AS mid\nRUN dir=target/debug sh check.sh\nFROM scratch\nCOPY --from=mid " + binary + " /app\n", want: named("check.sh")},
		{name: "cleanup", dockerfile: "RUN cargo build --release && rm -rf target/release/deps\nRUN cargo clean --release\n" + final, want: copied},
		{name: "two builds", dockerfile: "RUN cargo build && cp target/debug/x /x; cargo build --release\n" + final, want: taken("target/debug/x")},
		{name: "RUN before Cargo", dockerfile: "RUN ./clean.sh target\nRUN cargo build --release\n" + final, want: copied},
		{name: "RUN in a consumer", dockerfile: "RUN cargo build --release\n" + final + "RUN target/release/app\n", want: copied},
		{name: "RUN that mounts the binary", dockerfile: "RUN cargo build --release\nFROM scratch\nRUN --mount=from=builder,source=" + binary + ",target=/app /app release\n", want: copied},
		{name: "RUN that mounts the stage", dockerfile: "RUN cargo build --release\nFROM scratch\nRUN --mount=from=builder,target=/b /b" + binary + "\n", want: &shim.CargoUses{Shipped: true}},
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
