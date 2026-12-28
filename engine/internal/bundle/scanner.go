package bundle

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"path"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/Visorian/bomscan/engine/internal/errcode"
)

// Artifact holds per-file evidence for a layer cache. It retains neither
// generated code nor embedded sources. Widths and Mappings are unsigned
// varints, so most lines and positions cost one and three bytes respectively.
type Artifact struct {
	OversizedMap bool           `json:"oversizedMap,omitempty"`
	Widths       []byte         `json:"widths,omitempty"`
	Boundaries   []boundaryFact `json:"boundaries,omitempty"`
	File         string         `json:"file,omitempty"`
	Sources      []sourceFact   `json:"sources,omitempty"`
	Mappings     []byte         `json:"mappings,omitempty"`
	// Size and Vendor describe a script. The rest comes from a lockfile, license
	// report or bundler metafile.
	Size     int64         `json:"size,omitempty"`
	Vendor   bool          `json:"vendor,omitempty"`
	Outputs  []outputFact  `json:"outputs,omitempty"`
	Versions []versionFact `json:"versions,omitempty"`
	Report   bool          `json:"report,omitempty"`
}

type boundaryFact struct {
	Source string `json:"source"`
	Line   int    `json:"line"`
}

type sourceFact struct {
	Source string `json:"source"`
	Index  int    `json:"index"`
	SHA256 string `json:"sha256,omitempty"`
}

// Scanner reuses scratch space across a sequence of regular layer entries.
// Its zero value is ready to use.
type Scanner struct {
	buf    []byte
	reader *bufio.Reader
	decode []byte
}

const reuseLimit = 1 << 20

// Scan inspects one regular file at a clean relative path. Unrelated entries
// are left unread so the tar reader can skip them without an extra copy.
func (s *Scanner) Scan(ctx context.Context, name string, size int64, src io.Reader) (*Artifact, error) {
	generated, isMap := strings.CutSuffix(name, ".map")
	if size <= 0 || !javascript(generated) && !metadataFile(name) {
		return nil, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !javascript(generated) {
		return s.scanMetadata(ctx, name, size, src)
	}
	if isMap && size > maxMapBytes {
		// A later layer may remove this file. Keep the error until the final
		// overlay is known and let the tar reader skip the payload.
		return &Artifact{OversizedMap: true}, nil
	}
	input := &contextReader{ctx: ctx, reader: src}
	var data []byte
	if isMap || size <= reuseLimit {
		// The map parser seeks to fields in multiple passes. Keep only a
		// bounded scratch buffer across entries, even after a very large map.
		if size > reuseLimit {
			data = make([]byte, size)
		} else {
			if int64(cap(s.buf)) < size {
				s.buf = make([]byte, min(reuseLimit, max(64<<10, size, int64(cap(s.buf))*2)))
			}
			data = s.buf[:size]
		}
		if _, err := io.ReadFull(input, data); err != nil {
			return nil, err
		}
	}
	var a Artifact
	if isMap {
		// Slashes may be escaped in JSON, and Unicode escapes may
		// conceal the marker entirely.
		if !bytes.Contains(data, []byte("node_modules")) && !bytes.Contains(data, []byte(`\u`)) {
			return nil, nil
		}
		if s.decode == nil {
			s.decode = make([]byte, 4096)
		}
		r := recorder{ctx: ctx, artifact: &a, mapReader: s.buffered(nil), mapDecode: s.decode}
		defer s.reader.Reset(nil)
		if err := r.sourceMapFromReader(name, bytes.NewReader(data), maxMapBytes); err != nil {
			return nil, err
		}
		if len(a.Sources) == 0 {
			return nil, nil
		}
		return &a, nil
	}

	a.Size = size
	a.Vendor = vendorParts(name) != nil && (size > vendorFileLimit || !facade.Match(data))
	var widths lineWidths
	found := func(source string, line int) {
		a.Boundaries = append(a.Boundaries, boundaryFact{Source: source, Line: line})
	}
	if data != nil {
		widths.encoded = make([]byte, 0, bytes.Count(data, []byte{'\n'})+1)
		widths.Write(data)
		if bytes.Contains(data, moduleMarker) {
			input.reader = bytes.NewReader(data)
			reader := s.buffered(input)
			defer reader.Reset(nil)
			if err := scanJavaScriptReader(reader, found); err != nil {
				return nil, err
			}
		}
	} else {
		// Large scripts cannot be rewound in a tar stream. Feed the lexer
		// and UTF-16 counter together, without retaining their input.
		limited := &io.LimitedReader{R: input, N: size}
		reader := s.buffered(io.TeeReader(limited, &widths))
		defer reader.Reset(nil)
		if err := scanJavaScriptReader(reader, found); err != nil {
			return nil, err
		}
		if limited.N != 0 {
			return nil, io.ErrUnexpectedEOF
		}
	}
	if !widths.invalid && len(widths.partial) == 0 {
		a.Widths = widths.encoded
		if widths.column != 0 {
			a.Widths = binary.AppendUvarint(a.Widths, widths.column)
		}
	}
	return &a, nil
}

func (s *Scanner) buffered(src io.Reader) *bufio.Reader {
	if s.reader == nil {
		s.reader = bufio.NewReaderSize(src, 64<<10)
	} else {
		s.reader.Reset(src)
	}
	return s.reader
}

type lineWidths struct {
	encoded []byte
	partial []byte
	lines   int
	column  uint64
	invalid bool
}

// Write counts UTF-16 code units, including runes split across tar reads.
// A malformed or excessively long script cannot validate any mappings.
func (w *lineWidths) Write(data []byte) (int, error) {
	n := len(data)
	for len(data) > 0 && !w.invalid {
		switch {
		case len(w.partial) != 0:
			w.partial = append(w.partial, data[0])
			data = data[1:]
			if utf8.FullRune(w.partial) {
				r, size := utf8.DecodeRune(w.partial)
				w.invalid = size == 1
				w.column += uint64(utf16.RuneLen(r))
				w.partial = w.partial[:0]
			}
		case data[0] == '\n':
			w.lines++
			w.invalid = w.lines > maxGeneratedLines
			w.encoded = binary.AppendUvarint(w.encoded, w.column)
			w.column = 0
			data = data[1:]
		case data[0] < utf8.RuneSelf:
			i := 1
			for i < len(data) && data[i] < utf8.RuneSelf && data[i] != '\n' {
				i++
			}
			w.column += uint64(i)
			data = data[i:]
		case !utf8.FullRune(data):
			w.partial = append(w.partial, data...)
			return n, nil
		default:
			r, size := utf8.DecodeRune(data)
			w.invalid = size == 1
			w.column += uint64(utf16.RuneLen(r))
			data = data[size:]
		}
	}
	return n, nil
}

// Document resolves mapping-only evidence against the generated JavaScript
// that survived layer replacement, then emits the same CycloneDX as Record.
func Document(files map[string]*Artifact) ([]byte, error) {
	return DocumentForBuild(files, Build{})
}

// Build describes how the scanned files came about.
type Build struct {
	// Versions lists every installed version of each npm package by name. They
	// complete evidence without a version, and add no packages of their own.
	Versions map[string][]string `json:"versions"`
	// Copied lists scripts and source maps that the build took from a package
	// unchanged. Neither its installation nor its reports describe their content.
	Copied []string `json:"copied"`
}

// DocumentForBuild is Document with knowledge of the build.
func DocumentForBuild(files map[string]*Artifact, build Build) ([]byte, error) {
	r := recorder{packages: make(map[identity]map[evidence]struct{})}
	for name, a := range files {
		if a == nil {
			continue
		}
		generated, isMap := strings.CutSuffix(name, ".map")
		if !javascript(generated) {
			continue
		}
		if a.OversizedMap {
			return nil, &errcode.Failure{
				Code: errcode.LimitExceeded,
				Err:  fmt.Errorf("source map /%s exceeds %d-byte evidence limit", name, maxMapBytes),
			}
		}
		for _, b := range a.Boundaries {
			r.addBoundary(name, b)
		}
		if !isMap || len(a.Sources) == 0 {
			continue
		}
		var mapped map[int]bool
		// A hard link can expose a cached map under another filename.
		if js := files[generated]; js != nil && (a.File == "" || path.Join(path.Dir(name), a.File) == generated) {
			mapped = matchPositions(a.Mappings, js.Widths)
		}
		for _, fact := range a.Sources {
			if pkg, ok := packageOf(fact.Source); ok {
				r.addSource(name, pkg, fact, mapped[fact.Index])
			}
		}
	}
	resolve(r.packages, files, build, func(name string) (int64, bool) {
		if a := files[name]; a != nil && javascript(name) {
			return a.Size, true
		}
		return 0, false
	})
	return encodeDocument(context.Background(), r.packages, nil)
}

// Generated lines arrive in order. Only the lowest column for each source
// on a line can affect whether a mapping fits the eventual generated script.
type pendingMappings struct {
	minimum        map[int]int
	order          []int
	line, previous int
	encoded        []byte
}

func (p *pendingMappings) add(source, line, column int) {
	if p.line != line {
		p.flush()
		p.line = line
	}
	if old, ok := p.minimum[source]; ok {
		p.minimum[source] = min(column, old)
	} else {
		p.order = append(p.order, source)
		p.minimum[source] = column
	}
}

func (p *pendingMappings) flush() {
	for _, source := range p.order {
		p.encoded = binary.AppendUvarint(p.encoded, uint64(p.line-p.previous))
		p.encoded = binary.AppendUvarint(p.encoded, uint64(p.minimum[source]))
		p.encoded = binary.AppendUvarint(p.encoded, uint64(source))
		p.previous = p.line
		delete(p.minimum, source)
	}
	p.order = p.order[:0]
}

func (p *pendingMappings) finish() []byte {
	p.flush()
	return p.encoded
}

// Walk the line deltas and generated widths together, avoiding an expanded
// per-line index even for very large scripts.
func matchPositions(positions, widths []byte) map[int]bool {
	if len(positions) == 0 || len(widths) == 0 {
		return nil
	}
	matched := make(map[int]bool)
	lines, refs := bytes.NewReader(widths), bytes.NewReader(positions)
	width, err := binary.ReadUvarint(lines)
	if err != nil {
		return nil
	}
	for refs.Len() != 0 {
		delta, err := binary.ReadUvarint(refs)
		if err != nil {
			return nil
		}
		for range delta {
			if lines.Len() == 0 {
				return matched
			}
			width, err = binary.ReadUvarint(lines)
			if err != nil {
				return nil
			}
		}
		column, err := binary.ReadUvarint(refs)
		if err != nil {
			return nil
		}
		source, err := binary.ReadUvarint(refs)
		if err != nil {
			return nil
		}
		if column < width {
			matched[int(source)] = true
		}
	}
	return matched
}
