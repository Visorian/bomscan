package bundle

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"runtime"
	"strings"
	"testing"
)

type failAtReadSeeker struct {
	data   []byte
	pos    int64
	failAt int64
	err    error
	reads  int
	failOn int // if > 0, fail on this 1-based Seek+Read call
}

func (f *failAtReadSeeker) Read(p []byte) (int, error) {
	if f.failOn > 0 {
		f.reads++
		if f.reads == f.failOn {
			return 0, f.err
		}
	}
	if f.pos >= int64(len(f.data)) {
		return 0, io.EOF
	}
	if f.failAt >= 0 && f.pos >= f.failAt {
		return 0, f.err
	}
	end := int64(len(f.data))
	if f.failAt >= 0 && f.failAt < end {
		end = f.failAt
	}
	n := copy(p, f.data[f.pos:end])
	f.pos += int64(n)
	return n, nil
}

func (f *failAtReadSeeker) Seek(offset int64, whence int) (int64, error) {
	var next int64
	switch whence {
	case io.SeekStart:
		next = offset
	case io.SeekCurrent:
		next = f.pos + offset
	case io.SeekEnd:
		next = int64(len(f.data)) + offset
	default:
		return 0, errors.New("invalid whence")
	}
	if next < 0 {
		return 0, errors.New("negative seek")
	}
	f.pos = next
	return f.pos, nil
}

func TestStreamingLimitEnforcedOnTrailingWhitespaceIndependentOfStat(t *testing.T) {
	payload := `{"version":3,"sources":["../src/a.ts"],"mappings":""}     `
	limit := int64(len(payload) - 2) // Valid JSON fits, trailing whitespace crosses limit.
	r := recorder{
		ctx:       context.Background(),
		packages:  make(map[identity]map[evidence]struct{}),
		mapReader: bufio.NewReaderSize(nil, 64<<10),
		mapDecode: make([]byte, 4096),
	}
	err := r.sourceMapFromReader("app/grow.js.map", bytes.NewReader([]byte(payload)), limit)
	if err == nil || !strings.Contains(err.Error(), "evidence limit") {
		t.Fatalf("expected streaming evidence limit error on trailing whitespace, got: %v", err)
	}
}

func TestReadErrorsPropagateWithoutBecomingInvalidJSON(t *testing.T) {
	diskErr := errors.New("simulated EIO")

	t.Run("read failure after decimal point in skipped number", func(t *testing.T) {
		payload := []byte(`{"extra":12.34,"version":3,"sources":[]}`)
		dotIdx := int64(bytes.IndexByte(payload, '.') + 1)
		src := &failAtReadSeeker{data: payload, failAt: dotIdx, err: diskErr}
		r := recorder{
			ctx:       context.Background(),
			packages:  make(map[identity]map[evidence]struct{}),
			mapReader: bufio.NewReaderSize(nil, 64<<10),
			mapDecode: make([]byte, 4096),
		}
		err := r.sourceMapFromReader("app/fail-num.js.map", src, maxMapBytes)
		if !errors.Is(err, diskErr) {
			t.Fatalf("expected original read error %v, got %v", diskErr, err)
		}
	})

	t.Run("read failure on pass 2 sourcesContent opener", func(t *testing.T) {
		payload := []byte(`{"version":3,"sources":["../node_modules/.bun/io-pkg@1.0.0/node_modules/io-pkg/index.js"],"sourcesContent":["export const x = 1;"]}`)
		// Pass 1 reads entire small payload in 1 Read + 1 EOF Read (2 reads); fail on Read 3 (Pass 2 opener).
		src := &failAtReadSeeker{data: payload, failAt: -1, failOn: 3, err: diskErr}
		r := recorder{
			ctx:       context.Background(),
			packages:  make(map[identity]map[evidence]struct{}),
			mapReader: bufio.NewReaderSize(nil, 64<<10),
			mapDecode: make([]byte, 4096),
		}
		err := r.sourceMapFromReader("app/fail-pass2.js.map", src, maxMapBytes)
		if !errors.Is(err, diskErr) {
			t.Fatalf("expected original read error %v on pass 2, got %v", diskErr, err)
		}
	})
}

func TestIgnoredManyNamesMapDoesNotAllocatePerString(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"version":3,"file":"many.js","sources":["../src/a.ts"],"names":[`)
	for i := range 2000 {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `"identifier_%04d"`, i)
	}
	b.WriteString(`],"mappings":"AAAA"}`)
	data := []byte(b.String())

	br := bufio.NewReaderSize(nil, 64<<10)
	decodeBuf := make([]byte, 4096)
	rs := bytes.NewReader(data)
	allocs := testing.AllocsPerRun(5, func() {
		parsed, err := parseSourceMapPass1(context.Background(), rs, br, decodeBuf, maxMapBytes)
		if err != nil {
			t.Fatal(err)
		}
		if parsed.version != 3 || len(parsed.eligible) != 0 {
			t.Fatalf("unexpected parse result: %+v", parsed)
		}
	})
	if allocs > 50 {
		t.Fatalf("expected near-constant allocations for 2000 ignored names, got %.1f allocs/run", allocs)
	}
}

func TestLocatorMatcherParityAcrossChunkSizes(t *testing.T) {
	longSuffix := "../node_modules/.bun/long-suffix@1.2.3/node_modules/long-suffix/" + strings.Repeat("virtual/", 200_000) + "index.js"
	longPrefix := strings.Repeat("dir/", 300_000) + "node_modules/.bun/long-prefix@4.5.6/node_modules/long-prefix/a.js"
	longPrerelease := "../node_modules/.bun/long-pre@1.0.0-" + strings.Repeat("a", (1<<20)+8192) + "/node_modules/long-pre/index.js"
	longName := strings.Repeat("n", 400)
	longScopedName := "@" + strings.Repeat("s", 200) + "/" + strings.Repeat("p", 200)
	cases := []string{
		"../src/app.ts",
		"data:text/javascript;base64," + strings.Repeat("A", (1<<20)+128),
		"../node_modules/.bun/foo@1.0.0/node_modules/foo/index.js",
		"../node_modules/.bun/@scope+pkg@2.3.4+0123456789abcdef/node_modules/@scope/pkg/dist/main.mjs",
		"../node_modules/.bun/@scope/pkg@2.3.4/node_modules/@scope/pkg/a b.js",
		"../node_modules/.bun/@scope+a+b@1.0.0/node_modules/@scope/a+b/index.js",
		"../node_modules/.bun/@scope+a/b@1.0.0/node_modules/@scope/a/b/index.js",
		"../node_modules/.bun/@noscope@1.0.0/node_modules/@noscope/index.js",
		"../node_modules/.bun/pkg@1.0.0/node_modules/pkg/ä",
		"../node_modules/.bun/pkg@1.0.0/node_modules/pkg/",
		"../node_modules/.bun/pkg@1.0.0/node_modules/other/index.js",
		"../node_modules/.bun/pkg@1.0.0-/node_modules/pkg/index.js",
		"../node_modules/.bun/pkg@1.0.0+/node_modules/pkg/index.js",
		"../node_modules/.bun/pkg@1.0.0--/node_modules/pkg/index.js",
		"../node_modules/.bun/pkg@1.0.0+-/node_modules/pkg/index.js",
		"../node_modules/.bun/pkg@1.0.0-alpha+build.1/node_modules/pkg/index.js",
		"../node_modules/.bun/pkg@1.0.0+a+b/node_modules/pkg/index.js",
		"../node_modules/.bun/a@b@1.0.0/node_modules/a@b/index.js",
		"../node_modules/.bun/bad/path@1.0.0/node_modules/bad/path/index.js",
		"../node_modules/.bun/node_modules/.bun/pkg@1.0.0/node_modules/pkg/index.js",
		"../node_modules/.bun/" + longName + "@1.0.0/node_modules/" + longName + "/index.js",
		"../node_modules/.bun/" + longName + "@1.0.0/node_modules/" + strings.Repeat("m", 400) + "/index.js",
		"../node_modules/.bun/@" + strings.Repeat("s", 200) + "+" + strings.Repeat("p", 200) + "@1.0.0/node_modules/" + longScopedName + "/index.js",
		"../node_modules/.bun/unterminated@1.0.0-" + strings.Repeat("z", 4096),
		longSuffix,
		longPrefix,
		longPrerelease,
	}
	for _, tc := range cases {
		_, wantOK := locator(tc)
		chunkSizes := []int{1, 3, 7, 17, 18, 64, 4096}
		if len(tc) > 64<<10 {
			chunkSizes = []int{4096, 65536}
		}
		for _, size := range chunkSizes {
			var m locatorMatcher
			raw := []byte(tc)
			for i := 0; i < len(raw); i += size {
				end := min(i+size, len(raw))
				m.write(raw[i:end])
			}
			gotOK := m.qualified()
			if gotOK != wantOK {
				t.Fatalf("locatorMatcher mismatch (chunk=%d, len=%d): got %v, want %v", size, len(tc), gotOK, wantOK)
			}
		}
	}
}

func TestRejectedLongBunCandidateUsesBoundedMemory(t *testing.T) {
	// Construct a 4 MiB map whose sources contain two rejected multi-MiB Bun-prefixed
	// candidates (long prerelease with no /node_modules/, and long package name with
	// no /node_modules/) so any input-sized buffering fails immediately.
	const payloadSize = 2 << 20
	var b strings.Builder
	b.Grow(2*payloadSize + 256)
	b.WriteString(`{"version":3,"sources":["../node_modules/.bun/rejected@1.0.0-`)
	b.WriteString(strings.Repeat("a", payloadSize))
	b.WriteString(`","../node_modules/.bun/`)
	b.WriteString(strings.Repeat("b", payloadSize))
	b.WriteString(`"],"mappings":""}`)
	data := []byte(b.String())

	br := bufio.NewReaderSize(nil, 64<<10)
	decodeBuf := make([]byte, 4096)
	rs := bytes.NewReader(data)

	// Warm up once, then measure total heap bytes allocated while streaming 4 MiB of rejected candidates.
	if _, err := parseSourceMapPass1(context.Background(), rs, br, decodeBuf, maxMapBytes); err != nil {
		t.Fatal(err)
	}
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	parsed, err := parseSourceMapPass1(context.Background(), rs, br, decodeBuf, maxMapBytes)
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatal(err)
	}
	if len(parsed.eligible) != 0 {
		t.Fatalf("expected 0 eligible sources, got %+v", parsed.eligible)
	}
	allocated := after.TotalAlloc - before.TotalAlloc
	if allocated > 64<<10 {
		t.Fatalf("expected O(1) allocations (<64 KiB) for 4 MiB rejected Bun candidates, allocated %d bytes", allocated)
	}
}

func TestFilePathMatcherParityAndBoundedMemory(t *testing.T) {
	names := []string{"app.js.map", "app/sub/bundle.mjs.map"}
	files := []string{
		"",
		"app.js",
		"bundle.mjs",
		"./bundle.mjs",
		"/bundle.mjs",
		"/app.js",
		"../sub/bundle.mjs",
		"../../app/sub/bundle.mjs",
		"../../../app/sub/bundle.mjs",
		"a/b/../../bundle.mjs",
		"bundle.mjs/extra/..",
		"bundle.mjs/.",
		"bundle.mjs/",
		".../bundle.mjs",
		"other.mjs",
		strings.Repeat("./", 600_000) + "bundle.mjs",
		strings.Repeat("./", 600_000) + "other.mjs",
		strings.Repeat("deep/", 100_000) + strings.Repeat("../", 100_000) + "bundle.mjs",
		strings.Repeat("z", (1<<20)+1024) + "/../bundle.mjs",
	}
	for _, name := range names {
		generated := strings.TrimSuffix(name, ".map")
		for _, file := range files {
			want := file == "" || path.Clean(path.Join(path.Dir(name), file)) == generated
			chunkSizes := []int{1, 3, 7, 64}
			if len(file) > 64<<10 {
				chunkSizes = []int{4096, 65536}
			}
			for _, size := range chunkSizes {
				m := newFilePathMatcher(generated)
				raw := []byte(file)
				for i := 0; i < len(raw); i += size {
					m.write(raw[i:min(i+size, len(raw))])
				}
				if got := m.matches(); got != want {
					t.Fatalf("filePathMatcher(%q, len=%d, chunk=%d) = %v, want %v", name, len(file), size, got, want)
				}
			}
		}
	}

	// Allocation check on 2 MiB matching and mismatching file fields streamed through matchFileAt.
	for _, tc := range []struct {
		label string
		file  string
		want  bool
	}{
		{label: "matching", file: strings.Repeat("./", 1<<20) + "bundle.mjs", want: true},
		{label: "mismatching", file: strings.Repeat("./", 1<<20) + "other.mjs", want: false},
	} {
		t.Run(tc.label, func(t *testing.T) {
			encoded := []byte(`"` + tc.file + `"`)
			br := bufio.NewReaderSize(nil, 64<<10)
			decodeBuf := make([]byte, 4096)
			rs := bytes.NewReader(encoded)
			if _, err := matchFileAt(context.Background(), rs, br, decodeBuf, 0, maxMapBytes, "app/bundle.mjs"); err != nil {
				t.Fatal(err)
			}
			runtime.GC()
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			got, err := matchFileAt(context.Background(), rs, br, decodeBuf, 0, maxMapBytes, "app/bundle.mjs")
			runtime.ReadMemStats(&after)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("matchFileAt(%s) = %v, want %v", tc.label, got, tc.want)
			}
			allocated := after.TotalAlloc - before.TotalAlloc
			if allocated > 64<<10 {
				t.Fatalf("expected O(1) allocations (<64 KiB) for 2 MiB %s file field, allocated %d bytes", tc.label, allocated)
			}
		})
	}

	// End-to-end recorder.sourceMapFromReader allocation check for a 2 MiB mismatching file field
	// on a map with an eligible Bun source and nonempty mappings.
	t.Run("end-to-end mismatching file", func(t *testing.T) {
		payload := []byte(fmt.Sprintf(
			`{"version":3,"file":%q,"sources":["../node_modules/.bun/mm@1.0.0/node_modules/mm/index.js"],"mappings":"AAAA"}`,
			strings.Repeat("./", 1<<20)+"other.mjs",
		))
		r := recorder{
			ctx:       context.Background(),
			packages:  make(map[identity]map[evidence]struct{}),
			mapReader: bufio.NewReaderSize(nil, 64<<10),
			mapDecode: make([]byte, 4096),
		}
		rs := bytes.NewReader(payload)
		if err := r.sourceMapFromReader("app/bundle.mjs.map", rs, maxMapBytes); err != nil {
			t.Fatal(err)
		}
		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		if err := r.sourceMapFromReader("app/bundle.mjs.map", rs, maxMapBytes); err != nil {
			t.Fatal(err)
		}
		runtime.ReadMemStats(&after)
		if len(r.packages) != 0 {
			t.Fatalf("expected no evidence for mismatching file, got %+v", r.packages)
		}
		allocated := after.TotalAlloc - before.TotalAlloc
		if allocated > 64<<10 {
			t.Fatalf("expected O(1) allocations (<64 KiB) in sourceMapFromReader for 2 MiB mismatching file, allocated %d bytes", allocated)
		}
	})
}

func TestStreamMappedSourcesTracksOnlyWantedIndicesWhileValidatingAll(t *testing.T) {
	const totalSources = 5000
	const eligibleIdx = 3456
	// Build mappings that reference every source index 0..4999 on line 0:
	// First segment: col=0, src=0, origLine=0, origCol=0 ("AAAA")
	// Next 4999 segments: col+=0, src+=1, origLine+=0, origCol+=0 ("ACAA")
	var mappings strings.Builder
	mappings.WriteByte('"')
	mappings.WriteString("AAAA")
	for range totalSources - 1 {
		mappings.WriteString(",ACAA")
	}
	mappings.WriteByte('"')
	data := []byte(mappings.String())

	br := bufio.NewReaderSize(nil, 64<<10)
	decodeBuf := make([]byte, 4096)
	wanted := map[int]struct{}{eligibleIdx: {}}
	refs, valid, err := streamMappedSources(context.Background(), bytes.NewReader(data), br, decodeBuf, 0, int64(len(data)), totalSources, []int{10}, wanted, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !valid {
		t.Fatal("expected valid mappings")
	}
	if len(refs) != 1 || !refs[eligibleIdx] {
		t.Fatalf("expected referenced set bounded to eligible index %d only, got len=%d (%v)", eligibleIdx, len(refs), refs)
	}

	// Out-of-range unrelated source index must still invalidate the entire mappings field.
	badData := append(data[:len(data)-1:len(data)-1], []byte(`,ACAA"`)...)
	refs, valid, err = streamMappedSources(context.Background(), bytes.NewReader(badData), br, decodeBuf, 0, int64(len(badData)), totalSources, []int{10}, wanted, nil)
	if err != nil {
		t.Fatal(err)
	}
	if valid || len(refs) != 0 {
		t.Fatalf("expected invalid mappings when unrelated source index is out of range, got valid=%v refs=%v", valid, refs)
	}
}
