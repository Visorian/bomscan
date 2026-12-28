package bundle

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	maxJSONDepth      = 10000
	inlineSourceLimit = 4096
	maxKnownKeyBytes  = 64
)

var (
	errInvalidSourceMap = errors.New("invalid source map JSON")
	errMapTooLarge      = errors.New("source map exceeds size limit")
	errInvalidVLQ       = errors.New("invalid VLQ mapping")
	errInvalidScript    = errors.New("cannot validate mappings")
)

type eligibleSource struct {
	index        int
	source       string
	sourceOffset int64
	pkg          identity
}

// Only Bun's paths qualify beyond the inline limit.
func (s eligibleSource) bun() bool {
	_, ok := locator(s.source)
	return ok || s.sourceOffset >= 0
}

type sourceContentDigest struct {
	nonEmpty bool
	sha256   string
}

type parsedSourceMap struct {
	version              int
	file                 string
	fileOffset           int64
	sourcesCount         int
	eligible             []eligibleSource
	sourcesContentOffset int64
	mappingsOffset       int64
	hasMappings          bool
}

func (r *recorder) sourceMap(name string) error {
	file, err := r.root.Open(name)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if info.Size() > maxMapBytes {
		return fmt.Errorf("source map /%s exceeds %d-byte evidence limit", name, maxMapBytes)
	}
	return r.sourceMapFromReader(name, file, maxMapBytes)
}

func (r *recorder) sourceMapFromReader(name string, src io.ReadSeeker, limit int64) error {
	parsed, err := parseSourceMapPass1(r.ctx, src, r.mapReader, r.mapDecode, limit)
	if err != nil {
		if r.ctx.Err() != nil {
			return r.ctx.Err()
		}
		if errors.Is(err, errMapTooLarge) {
			return fmt.Errorf("source map /%s exceeds %d-byte evidence limit", name, limit)
		}
		if errors.Is(err, errInvalidSourceMap) {
			return nil
		}
		return err
	}
	if parsed.version != 3 || len(parsed.eligible) == 0 {
		return nil
	}

	wanted := make(map[int]struct{}, len(parsed.eligible))
	for _, entry := range parsed.eligible {
		wanted[entry.index] = struct{}{}
	}

	var contentDigests map[int]sourceContentDigest
	if parsed.sourcesContentOffset >= 0 {
		contentDigests, err = hashEligibleSourcesContent(r.ctx, src, r.mapReader, r.mapDecode, parsed.sourcesContentOffset, limit, wanted)
		if err != nil {
			if r.ctx.Err() != nil {
				return r.ctx.Err()
			}
			if errors.Is(err, errMapTooLarge) {
				return fmt.Errorf("source map /%s exceeds %d-byte evidence limit", name, limit)
			}
			if errors.Is(err, errInvalidSourceMap) {
				return nil
			}
			return err
		}
	}

	mapped := map[int]bool{}
	var pending *pendingMappings
	generated := strings.TrimSuffix(name, ".map")
	if parsed.hasMappings && parsed.mappingsOffset >= 0 && javascript(generated) {
		var matchingFile bool
		if parsed.fileOffset >= 0 {
			matchingFile, err = matchFileAt(r.ctx, src, r.mapReader, r.mapDecode, parsed.fileOffset, limit, generated)
			if err != nil {
				if r.ctx.Err() != nil {
					return r.ctx.Err()
				}
				if errors.Is(err, errMapTooLarge) {
					return fmt.Errorf("source map /%s exceeds %d-byte evidence limit", name, limit)
				}
				if errors.Is(err, errInvalidSourceMap) {
					return nil
				}
				return err
			}
			if matchingFile && r.artifact != nil {
				r.artifact.File = path.Base(generated)
			}
		} else if r.artifact != nil {
			// A hard link might give the map a different name. Validate
			// this field against the visible path when resolving the image.
			r.artifact.File = parsed.file
			matchingFile = true
		} else {
			matchingFile = parsed.file == "" || path.Clean(path.Join(path.Dir(name), parsed.file)) == generated
		}
		if matchingFile {
			var lengths []int
			if r.artifact == nil {
				lengths, err = r.lineLengths(generated)
			} else {
				// For layer scans the generated file can arrive in a different
				// layer or be replaced before we assemble the final image.
				pending = &pendingMappings{minimum: make(map[int]int)}
			}
			// Only Bun's own bundles are certain to be valid. Other scripts can
			// still have retained source content.
			ignored := errors.Is(err, fs.ErrNotExist) || errors.Is(err, errInvalidScript) && !slices.ContainsFunc(parsed.eligible, eligibleSource.bun)
			if err != nil && !ignored {
				return err
			}
			if err == nil {
				references, valid, err := streamMappedSources(r.ctx, src, r.mapReader, r.mapDecode, parsed.mappingsOffset, limit, parsed.sourcesCount, lengths, wanted, pending)
				if err != nil {
					if r.ctx.Err() != nil {
						return r.ctx.Err()
					}
					if errors.Is(err, errMapTooLarge) {
						return fmt.Errorf("source map /%s exceeds %d-byte evidence limit", name, limit)
					}
					if errors.Is(err, errInvalidSourceMap) {
						return nil
					}
					return err
				}
				if valid {
					mapped = references
					if pending != nil {
						r.artifact.Mappings = pending.finish()
					}
				}
			}
		}
	}

	for _, entry := range parsed.eligible {
		if err := r.ctx.Err(); err != nil {
			return err
		}
		digest, hasContent := contentDigests[entry.index]
		hasContent = hasContent && digest.nonEmpty
		hasMapping := mapped[entry.index]
		if !hasContent && !hasMapping {
			continue
		}
		source := entry.source
		pkg := entry.pkg
		if entry.sourceOffset >= 0 {
			source, err = readStringAt(r.ctx, src, r.mapReader, r.mapDecode, entry.sourceOffset, limit)
			if err != nil {
				if r.ctx.Err() != nil {
					return r.ctx.Err()
				}
				if errors.Is(err, errMapTooLarge) {
					return fmt.Errorf("source map /%s exceeds %d-byte evidence limit", name, limit)
				}
				if errors.Is(err, errInvalidSourceMap) {
					return nil
				}
				return err
			}
			var ok bool
			pkg, ok = locator(source)
			if !ok {
				continue
			}
		}
		fact := sourceFact{Source: source, Index: entry.index, SHA256: digest.sha256}
		if r.artifact != nil {
			r.artifact.Sources = append(r.artifact.Sources, fact)
		} else {
			r.addSource(name, pkg, fact, hasMapping)
		}
	}
	return nil
}

func (r *recorder) addSource(name string, pkg identity, fact sourceFact, mapped bool) {
	if fact.SHA256 != "" {
		r.add(pkg, evidence{Path: "/" + name, Kind: "source-map-content", Source: fact.Source, SourceIndex: &fact.Index, SHA256: fact.SHA256})
	}
	if mapped {
		r.add(pkg, evidence{Path: "/" + name, Kind: "source-map-mapping", Source: fact.Source, SourceIndex: &fact.Index, GeneratedPath: "/" + strings.TrimSuffix(name, ".map")})
	}
}

type boundedContextReader struct {
	ctx       context.Context
	reader    io.Reader
	limit     int64
	readBytes int64
}

func (c *boundedContextReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	if c.readBytes > c.limit {
		return 0, errMapTooLarge
	}
	remaining := c.limit - c.readBytes + 1
	if int64(len(p)) > remaining {
		p = p[:remaining]
	}
	n, err := c.reader.Read(p)
	c.readBytes += int64(n)
	if c.readBytes > c.limit {
		return 0, errMapTooLarge
	}
	return n, err
}

type jsonStream struct {
	ctx        context.Context
	baseOffset int64
	counter    *boundedContextReader
	br         *bufio.Reader
	decodeBuf  []byte
}

func newJSONStream(ctx context.Context, src io.ReadSeeker, br *bufio.Reader, decodeBuf []byte, offset, limit int64) (*jsonStream, error) {
	if offset > limit {
		return nil, errMapTooLarge
	}
	if _, err := src.Seek(offset, io.SeekStart); err != nil {
		return nil, err
	}
	counter := &boundedContextReader{
		ctx:    ctx,
		reader: src,
		limit:  limit - offset,
	}
	if br == nil {
		br = bufio.NewReaderSize(counter, 64<<10)
	} else {
		br.Reset(counter)
	}
	if len(decodeBuf) < utf8.UTFMax {
		decodeBuf = make([]byte, 4096)
	}
	return &jsonStream{
		ctx:        ctx,
		baseOffset: offset,
		counter:    counter,
		br:         br,
		decodeBuf:  decodeBuf,
	}, nil
}

func (s *jsonStream) offset() int64 {
	return s.baseOffset + s.counter.readBytes - int64(s.br.Buffered())
}

func (s *jsonStream) readByte() (byte, error) {
	b, err := s.br.ReadByte()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return 0, errInvalidSourceMap
		}
		return 0, err
	}
	return b, nil
}

func (s *jsonStream) peekByte() (byte, error) {
	p, err := s.br.Peek(1)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return 0, errInvalidSourceMap
		}
		return 0, err
	}
	return p[0], nil
}

func (s *jsonStream) peekByteOrEOF() (byte, bool, error) {
	p, err := s.br.Peek(1)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return 0, true, nil
		}
		return 0, false, err
	}
	return p[0], false, nil
}

func (s *jsonStream) skipWS() error {
	for {
		b, err := s.br.ReadByte()
		if err != nil {
			return err
		}
		switch b {
		case ' ', '\t', '\r', '\n':
			continue
		default:
			return s.br.UnreadByte()
		}
	}
}

func (s *jsonStream) skipWSNonEOF() error {
	if err := s.skipWS(); err != nil {
		if errors.Is(err, io.EOF) {
			return errInvalidSourceMap
		}
		return err
	}
	return nil
}

func (s *jsonStream) expectByte(want byte) error {
	b, err := s.readByte()
	if err != nil {
		return err
	}
	if b != want {
		return errInvalidSourceMap
	}
	return nil
}

func (s *jsonStream) expectLiteral(lit string) error {
	for i := range len(lit) {
		b, err := s.readByte()
		if err != nil {
			return err
		}
		if b != lit[i] {
			return errInvalidSourceMap
		}
	}
	return nil
}

// readInlineString decodes a JSON string into dst. If the decoded bytes fit in
// dst, it returns (len, false, nil); otherwise it finishes validating and
// consuming the string with O(1) memory and returns (0, true, nil).
func (s *jsonStream) readInlineString(dst []byte) (int, bool, error) {
	n := 0
	overflowed := false
	err := s.streamString(func(chunk []byte) error {
		if overflowed {
			return nil
		}
		if n+len(chunk) > len(dst) {
			overflowed = true
			n = 0
			return nil
		}
		n += copy(dst[n:], chunk)
		return nil
	})
	if err != nil {
		return 0, false, err
	}
	if overflowed {
		return 0, true, nil
	}
	return n, false, nil
}

// streamString decodes a JSON string starting at the opening '"' and invokes
// emit on chunks of decoded UTF-8 bytes matching encoding/json's escape and
// surrogate-pair rules while reusing s.decodeBuf so ignored and streamed
// strings perform zero per-string heap allocations.
func (s *jsonStream) streamString(emit func([]byte) error) error {
	if err := s.expectByte('"'); err != nil {
		return err
	}
	buf := s.decodeBuf
	n := 0
	flush := func() error {
		if n == 0 || emit == nil {
			n = 0
			return nil
		}
		err := emit(buf[:n])
		n = 0
		return err
	}
	appendByte := func(c byte) error {
		if emit == nil {
			return nil
		}
		if n == len(buf) {
			if err := flush(); err != nil {
				return err
			}
		}
		buf[n] = c
		n++
		return nil
	}
	appendBytes := func(p []byte) error {
		if emit == nil {
			return nil
		}
		if n+len(p) > len(buf) {
			if err := flush(); err != nil {
				return err
			}
		}
		copy(buf[n:], p)
		n += len(p)
		return nil
	}
	appendRune := func(r rune) error {
		if emit == nil {
			return nil
		}
		if n+utf8.UTFMax > len(buf) {
			if err := flush(); err != nil {
				return err
			}
		}
		n += utf8.EncodeRune(buf[n:], r)
		return nil
	}

	for {
		b, err := s.readByte()
		if err != nil {
			return err
		}
		if b == '"' {
			return flush()
		}
		if b < 0x20 {
			return errInvalidSourceMap
		}
		if b == '\\' {
			esc, err := s.readByte()
			if err != nil {
				return err
			}
			switch esc {
			case '"', '\\', '/':
				if err := appendByte(esc); err != nil {
					return err
				}
			case 'b':
				if err := appendByte('\b'); err != nil {
					return err
				}
			case 'f':
				if err := appendByte('\f'); err != nil {
					return err
				}
			case 'n':
				if err := appendByte('\n'); err != nil {
					return err
				}
			case 'r':
				if err := appendByte('\r'); err != nil {
					return err
				}
			case 't':
				if err := appendByte('\t'); err != nil {
					return err
				}
			case 'u':
				r1, err := s.readHex4()
				if err != nil {
					return err
				}
				if r1 >= 0xD800 && r1 <= 0xDBFF {
					peek, peekErr := s.br.Peek(6)
					if peekErr != nil && !errors.Is(peekErr, io.EOF) {
						return peekErr
					}
					if len(peek) == 6 && peek[0] == '\\' && peek[1] == 'u' {
						if r2, ok := parseHex4(peek[2:6]); ok && r2 >= 0xDC00 && r2 <= 0xDFFF {
							if _, err := s.br.Discard(6); err != nil {
								return err
							}
							if err := appendRune(utf16.DecodeRune(r1, r2)); err != nil {
								return err
							}
							continue
						}
					}
					if err := appendRune(utf8.RuneError); err != nil {
						return err
					}
				} else if r1 >= 0xDC00 && r1 <= 0xDFFF {
					if err := appendRune(utf8.RuneError); err != nil {
						return err
					}
				} else {
					if err := appendRune(r1); err != nil {
						return err
					}
				}
			default:
				return errInvalidSourceMap
			}
			continue
		}
		if b < 0x80 {
			if emit != nil {
				if n == len(buf) {
					if err := flush(); err != nil {
						return err
					}
				}
				buf[n] = b
				n++
			}
			continue
		}
		// Multi-byte UTF-8 sequence: match encoding/json by replacing invalid
		// sequences with utf8.RuneError without rejecting valid source text.
		var raw [4]byte
		raw[0] = b
		peek, peekErr := s.br.Peek(3)
		if peekErr != nil && !errors.Is(peekErr, io.EOF) {
			return peekErr
		}
		copied := copy(raw[1:], peek)
		r, size := utf8.DecodeRune(raw[:1+copied])
		if r == utf8.RuneError && size == 1 {
			if err := appendRune(utf8.RuneError); err != nil {
				return err
			}
			continue
		}
		if size > 1 {
			if _, err := s.br.Discard(size - 1); err != nil {
				return err
			}
		}
		if err := appendBytes(raw[:size]); err != nil {
			return err
		}
	}
}

func (s *jsonStream) readHex4() (rune, error) {
	var raw [4]byte
	for i := range raw {
		b, err := s.readByte()
		if err != nil {
			return 0, err
		}
		raw[i] = b
	}
	r, ok := parseHex4(raw[:])
	if !ok {
		return 0, errInvalidSourceMap
	}
	return r, nil
}

func parseHex4(raw []byte) (rune, bool) {
	if len(raw) != 4 {
		return 0, false
	}
	var value rune
	for _, b := range raw {
		var nibble rune
		switch {
		case b >= '0' && b <= '9':
			nibble = rune(b - '0')
		case b >= 'a' && b <= 'f':
			nibble = rune(b-'a') + 10
		case b >= 'A' && b <= 'F':
			nibble = rune(b-'A') + 10
		default:
			return 0, false
		}
		value = (value << 4) | nibble
	}
	return value, true
}

func (s *jsonStream) readIntOrNull() (value int, isNull bool, err error) {
	b, err := s.peekByte()
	if err != nil {
		return 0, false, err
	}
	if b == 'n' {
		if err := s.expectLiteral("null"); err != nil {
			return 0, false, err
		}
		return 0, true, nil
	}
	var raw [32]byte
	n := 0
	if b == '-' {
		c, err := s.readByte()
		if err != nil {
			return 0, false, err
		}
		raw[n] = c
		n++
		b, err = s.peekByte()
		if err != nil {
			return 0, false, err
		}
	}
	if b == '0' {
		c, err := s.readByte()
		if err != nil {
			return 0, false, err
		}
		raw[n] = c
		n++
	} else if b >= '1' && b <= '9' {
		for {
			next, eof, err := s.peekByteOrEOF()
			if err != nil {
				return 0, false, err
			}
			if eof || next < '0' || next > '9' {
				break
			}
			if n >= len(raw) {
				return 0, false, errInvalidSourceMap
			}
			c, err := s.readByte()
			if err != nil {
				return 0, false, err
			}
			raw[n] = c
			n++
		}
	} else {
		return 0, false, errInvalidSourceMap
	}
	// Reject non-integer numbers (fractional, exponential, or trailing digits like 01).
	next, eof, err := s.peekByteOrEOF()
	if err != nil {
		return 0, false, err
	}
	if !eof && (next == '.' || next == 'e' || next == 'E' || (next >= '0' && next <= '9')) {
		return 0, false, errInvalidSourceMap
	}
	v, err := strconv.Atoi(string(raw[:n]))
	if err != nil {
		return 0, false, errInvalidSourceMap
	}
	return v, false, nil
}

func (s *jsonStream) skipDigits() error {
	for {
		next, eof, err := s.peekByteOrEOF()
		if err != nil {
			return err
		}
		if eof || next < '0' || next > '9' {
			return nil
		}
		if _, err := s.readByte(); err != nil {
			return err
		}
	}
}

func (s *jsonStream) skipNumber() error {
	b, err := s.readByte()
	if err != nil {
		return err
	}
	if b == '-' {
		b, err = s.readByte()
		if err != nil {
			return err
		}
	}
	switch {
	case b == '0':
	case b >= '1' && b <= '9':
		if err := s.skipDigits(); err != nil {
			return err
		}
	default:
		return errInvalidSourceMap
	}
	next, eof, err := s.peekByteOrEOF()
	if err != nil {
		return err
	}
	if !eof && next == '.' {
		if _, err := s.readByte(); err != nil {
			return err
		}
		first, err := s.readByte()
		if err != nil {
			return err
		}
		if first < '0' || first > '9' {
			return errInvalidSourceMap
		}
		if err := s.skipDigits(); err != nil {
			return err
		}
		next, eof, err = s.peekByteOrEOF()
		if err != nil {
			return err
		}
	}
	if !eof && (next == 'e' || next == 'E') {
		if _, err := s.readByte(); err != nil {
			return err
		}
		sign, signEOF, err := s.peekByteOrEOF()
		if err != nil {
			return err
		}
		if !signEOF && (sign == '+' || sign == '-') {
			if _, err := s.readByte(); err != nil {
				return err
			}
		}
		first, err := s.readByte()
		if err != nil {
			return err
		}
		if first < '0' || first > '9' {
			return errInvalidSourceMap
		}
		if err := s.skipDigits(); err != nil {
			return err
		}
	}
	return nil
}

// skipValue validates and skips one arbitrary JSON value iteratively up to
// maxJSONDepth (matching encoding/json's 10000 nesting limit without Go stack
// recursion).
func (s *jsonStream) skipValue(startDepth int) error {
	// Stack holds expected container closing delimiter ('}' or ']').
	var stack []byte
	for {
		if err := s.skipWSNonEOF(); err != nil {
			return err
		}
		b, err := s.peekByte()
		if err != nil {
			return err
		}
		switch b {
		case '"':
			if err := s.streamString(nil); err != nil {
				return err
			}
		case 't':
			if err := s.expectLiteral("true"); err != nil {
				return err
			}
		case 'f':
			if err := s.expectLiteral("false"); err != nil {
				return err
			}
		case 'n':
			if err := s.expectLiteral("null"); err != nil {
				return err
			}
		case '{':
			if startDepth+len(stack)+1 > maxJSONDepth {
				return errInvalidSourceMap
			}
			if _, err := s.readByte(); err != nil {
				return err
			}
			if err := s.skipWSNonEOF(); err != nil {
				return err
			}
			next, err := s.peekByte()
			if err != nil {
				return err
			}
			if next == '}' {
				if _, err := s.readByte(); err != nil {
					return err
				}
			} else {
				stack = append(stack, '}')
				if err := s.streamString(nil); err != nil {
					return err
				}
				if err := s.skipWSNonEOF(); err != nil {
					return err
				}
				if err := s.expectByte(':'); err != nil {
					return err
				}
				continue
			}
		case '[':
			if startDepth+len(stack)+1 > maxJSONDepth {
				return errInvalidSourceMap
			}
			if _, err := s.readByte(); err != nil {
				return err
			}
			if err := s.skipWSNonEOF(); err != nil {
				return err
			}
			next, err := s.peekByte()
			if err != nil {
				return err
			}
			if next == ']' {
				if _, err := s.readByte(); err != nil {
					return err
				}
			} else {
				stack = append(stack, ']')
				continue
			}
		default:
			if b == '-' || (b >= '0' && b <= '9') {
				if err := s.skipNumber(); err != nil {
					return err
				}
			} else {
				return errInvalidSourceMap
			}
		}

		// Close any completed containers and advance to the next sibling value.
		for len(stack) > 0 {
			if err := s.skipWSNonEOF(); err != nil {
				return err
			}
			sep, err := s.readByte()
			if err != nil {
				return err
			}
			closing := stack[len(stack)-1]
			if sep == closing {
				stack = stack[:len(stack)-1]
				continue
			}
			if sep != ',' {
				return errInvalidSourceMap
			}
			if closing == '}' {
				if err := s.skipWSNonEOF(); err != nil {
					return err
				}
				if err := s.streamString(nil); err != nil {
					return err
				}
				if err := s.skipWSNonEOF(); err != nil {
					return err
				}
				if err := s.expectByte(':'); err != nil {
					return err
				}
			}
			break
		}
		if len(stack) == 0 {
			return nil
		}
	}
}

func parseSourceMapPass1(ctx context.Context, src io.ReadSeeker, br *bufio.Reader, decodeBuf []byte, limit int64) (parsedSourceMap, error) {
	result := parsedSourceMap{
		fileOffset:           -1,
		sourcesContentOffset: -1,
		mappingsOffset:       -1,
	}
	var backingEligible map[int]eligibleSource
	var keyBuf [maxKnownKeyBytes]byte
	var fileBuf [inlineSourceLimit]byte
	s, err := newJSONStream(ctx, src, br, decodeBuf, 0, limit)
	if err != nil {
		return result, err
	}
	if err := s.skipWSNonEOF(); err != nil {
		return result, err
	}
	if err := s.expectByte('{'); err != nil {
		return result, err
	}
	if err := s.skipWSNonEOF(); err != nil {
		return result, err
	}
	if next, err := s.peekByte(); err != nil {
		return result, err
	} else if next == '}' {
		if _, err := s.readByte(); err != nil {
			return result, err
		}
		return result, ensureTrailingWSOnly(s)
	}

	for {
		if err := s.skipWSNonEOF(); err != nil {
			return result, err
		}
		keyLen, keyOverflow, err := s.readInlineString(keyBuf[:])
		if err != nil {
			return result, err
		}
		key := string(keyBuf[:keyLen])
		if err := s.skipWSNonEOF(); err != nil {
			return result, err
		}
		if err := s.expectByte(':'); err != nil {
			return result, err
		}
		if err := s.skipWSNonEOF(); err != nil {
			return result, err
		}
		// Match encoding/json's case-insensitive struct-tag matching and scalar null
		// semantics: JSON null is a no-op for scalar fields (version, file, mappings)
		// and clears slice fields (sources, sourcesContent).
		switch {
		case !keyOverflow && strings.EqualFold(key, "version"):
			v, isNull, err := s.readIntOrNull()
			if err != nil {
				return result, err
			}
			if !isNull {
				result.version = v
			}
		case !keyOverflow && strings.EqualFold(key, "file"):
			b, err := s.peekByte()
			if err != nil {
				return result, err
			}
			if b == 'n' {
				if err := s.expectLiteral("null"); err != nil {
					return result, err
				}
			} else {
				offset := s.offset()
				n, overflowed, err := s.readInlineString(fileBuf[:])
				if err != nil {
					return result, err
				}
				if overflowed {
					result.file = ""
					result.fileOffset = offset
				} else {
					result.file = string(fileBuf[:n])
					result.fileOffset = -1
				}
			}
		case !keyOverflow && strings.EqualFold(key, "sources"):
			count, reset, err := parseSourcesArray(s, &backingEligible)
			if err != nil {
				return result, err
			}
			if reset {
				backingEligible = nil
			}
			result.sourcesCount = count
		case !keyOverflow && strings.EqualFold(key, "sourcesContent"):
			b, err := s.peekByte()
			if err != nil {
				return result, err
			}
			if b == 'n' {
				if err := s.expectLiteral("null"); err != nil {
					return result, err
				}
				result.sourcesContentOffset = -1
			} else {
				offset := s.offset()
				if err := validateSourcesContentArray(s); err != nil {
					return result, err
				}
				result.sourcesContentOffset = offset
			}
		case !keyOverflow && strings.EqualFold(key, "mappings"):
			b, err := s.peekByte()
			if err != nil {
				return result, err
			}
			if b == 'n' {
				if err := s.expectLiteral("null"); err != nil {
					return result, err
				}
			} else {
				offset := s.offset()
				nonEmpty := false
				if err := s.streamString(func(chunk []byte) error {
					if len(chunk) > 0 {
						nonEmpty = true
					}
					return nil
				}); err != nil {
					return result, err
				}
				result.mappingsOffset = offset
				result.hasMappings = nonEmpty
			}
		default:
			if err := s.skipValue(1); err != nil {
				return result, err
			}
		}

		if err := s.skipWSNonEOF(); err != nil {
			return result, err
		}
		sep, err := s.readByte()
		if err != nil {
			return result, err
		}
		if sep == '}' {
			if err := ensureTrailingWSOnly(s); err != nil {
				return result, err
			}
			result.eligible = finalizeEligibleSources(backingEligible, result.sourcesCount)
			return result, nil
		}
		if sep != ',' {
			return result, errInvalidSourceMap
		}
	}
}

func finalizeEligibleSources(backing map[int]eligibleSource, count int) []eligibleSource {
	if len(backing) == 0 || count <= 0 {
		return nil
	}
	eligible := make([]eligibleSource, 0, min(len(backing), count))
	for idx, entry := range backing {
		if idx < count {
			eligible = append(eligible, entry)
		}
	}
	slices.SortFunc(eligible, func(a, b eligibleSource) int {
		return cmp.Compare(a.index, b.index)
	})
	return eligible
}

func ensureTrailingWSOnly(s *jsonStream) error {
	if err := s.skipWS(); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return err
	}
	return errInvalidSourceMap
}

// parseSourcesArray parses a "sources" field while preserving encoding/json's
// slice backing-array semantics across duplicate "sources" keys: null and []
// drop the backing array, while a non-empty array updates indices 0..count-1
// (leaving null elements untouched) without clearing indices >= count so a
// later regrown array with null elements still retains earlier entries.
func parseSourcesArray(s *jsonStream, backing *map[int]eligibleSource) (int, bool, error) {
	b, err := s.peekByte()
	if err != nil {
		return 0, false, err
	}
	if b == 'n' {
		return 0, true, s.expectLiteral("null")
	}
	if err := s.expectByte('['); err != nil {
		return 0, false, err
	}
	if err := s.skipWSNonEOF(); err != nil {
		return 0, false, err
	}
	if next, err := s.peekByte(); err != nil {
		return 0, false, err
	} else if next == ']' {
		_, err = s.readByte()
		return 0, true, err
	}
	count := 0
	var inline [inlineSourceLimit]byte
	var matcher locatorMatcher
	for {
		if err := s.skipWSNonEOF(); err != nil {
			return 0, false, err
		}
		next, err := s.peekByte()
		if err != nil {
			return 0, false, err
		}
		if next == 'n' {
			if err := s.expectLiteral("null"); err != nil {
				return 0, false, err
			}
			// Match encoding/json slice reuse: decoding null into an existing
			// string element leaves (*backing)[count] unchanged.
		} else {
			strOffset := s.offset()
			matcher.reset()
			inlineLen := 0
			overflowed := false
			if err := s.streamString(func(chunk []byte) error {
				matcher.write(chunk)
				if !overflowed {
					if inlineLen+len(chunk) <= len(inline) {
						copy(inline[inlineLen:], chunk)
						inlineLen += len(chunk)
					} else {
						overflowed = true
					}
				}
				return nil
			}); err != nil {
				return 0, false, err
			}
			entry, eligible := eligibleSource{index: count, sourceOffset: -1}, false
			if overflowed {
				entry.sourceOffset, eligible = strOffset, matcher.qualified()
			} else if bytes.Contains(inline[:inlineLen], moduleMarker) {
				entry.source = string(inline[:inlineLen])
				entry.pkg, eligible = packageOf(entry.source)
			}
			if !eligible {
				delete(*backing, count)
			} else {
				if *backing == nil {
					*backing = make(map[int]eligibleSource)
				}
				(*backing)[count] = entry
			}
		}
		count++
		if err := s.skipWSNonEOF(); err != nil {
			return 0, false, err
		}
		sep, err := s.readByte()
		if err != nil {
			return 0, false, err
		}
		if sep == ']' {
			return count, false, nil
		}
		if sep != ',' {
			return 0, false, errInvalidSourceMap
		}
	}
}

func readStringAt(ctx context.Context, src io.ReadSeeker, br *bufio.Reader, decodeBuf []byte, offset, limit int64) (string, error) {
	s, err := newJSONStream(ctx, src, br, decodeBuf, offset, limit)
	if err != nil {
		return "", err
	}
	var out strings.Builder
	if err := s.streamString(func(chunk []byte) error {
		out.Write(chunk)
		return nil
	}); err != nil {
		return "", err
	}
	return out.String(), nil
}

// filePathMatcher evaluates `file == "" || path.Clean(path.Join(path.Dir(name), file)) == generated`
// incrementally over streamed UTF-8 chunks of `file` in O(len(generated)) memory,
// independent of the length of `file` or the depth of its path segments.
type filePathMatcher struct {
	targetSegs    []string
	matchedPrefix int
	divergedDepth int
	impossible    bool
	sawAnyByte    bool
	segLen        int
	dotCount      int
	segMatches    bool
}

func newFilePathMatcher(generated string) filePathMatcher {
	segs := strings.Split(generated, "/")
	m := filePathMatcher{
		targetSegs:    segs,
		matchedPrefix: len(segs) - 1,
	}
	m.resetSegment()
	return m
}

func (m *filePathMatcher) resetSegment() {
	m.segLen = 0
	m.dotCount = 0
	m.segMatches = !m.impossible && m.divergedDepth == 0 && m.matchedPrefix < len(m.targetSegs)
}

func (m *filePathMatcher) finishSegment() {
	if m.segLen == 0 || (m.segLen == 1 && m.dotCount == 1) {
		m.resetSegment()
		return
	}
	if !m.impossible {
		if m.segLen == 2 && m.dotCount == 2 {
			switch {
			case m.divergedDepth > 0:
				m.divergedDepth--
			case m.matchedPrefix > 0:
				m.matchedPrefix--
			default:
				m.impossible = true
			}
		} else if m.divergedDepth > 0 {
			m.divergedDepth++
		} else if m.segMatches && m.segLen == len(m.targetSegs[m.matchedPrefix]) {
			m.matchedPrefix++
		} else {
			m.divergedDepth = 1
		}
	}
	m.resetSegment()
}

func (m *filePathMatcher) write(chunk []byte) {
	if len(chunk) == 0 {
		return
	}
	m.sawAnyByte = true
	if m.impossible {
		return
	}
	for _, b := range chunk {
		if b == '/' {
			m.finishSegment()
			if m.impossible {
				return
			}
			continue
		}
		if b == '.' {
			m.dotCount++
		}
		if m.segMatches {
			want := m.targetSegs[m.matchedPrefix]
			if m.segLen >= len(want) || b != want[m.segLen] {
				m.segMatches = false
			}
		}
		m.segLen++
	}
}

func (m *filePathMatcher) matches() bool {
	if !m.sawAnyByte {
		return true
	}
	m.finishSegment()
	return !m.impossible && m.divergedDepth == 0 && m.matchedPrefix == len(m.targetSegs)
}

func matchFileAt(ctx context.Context, src io.ReadSeeker, br *bufio.Reader, decodeBuf []byte, offset, limit int64, generated string) (bool, error) {
	s, err := newJSONStream(ctx, src, br, decodeBuf, offset, limit)
	if err != nil {
		return false, err
	}
	matcher := newFilePathMatcher(generated)
	if err := s.streamString(func(chunk []byte) error {
		matcher.write(chunk)
		return nil
	}); err != nil {
		return false, err
	}
	return matcher.matches(), nil
}

func validateSourcesContentArray(s *jsonStream) error {
	if err := s.expectByte('['); err != nil {
		return err
	}
	if err := s.skipWSNonEOF(); err != nil {
		return err
	}
	if next, err := s.peekByte(); err != nil {
		return err
	} else if next == ']' {
		_, err = s.readByte()
		return err
	}
	for {
		if err := s.skipWSNonEOF(); err != nil {
			return err
		}
		next, err := s.peekByte()
		if err != nil {
			return err
		}
		if next == 'n' {
			if err := s.expectLiteral("null"); err != nil {
				return err
			}
		} else {
			if err := s.streamString(nil); err != nil {
				return err
			}
		}
		if err := s.skipWSNonEOF(); err != nil {
			return err
		}
		sep, err := s.readByte()
		if err != nil {
			return err
		}
		if sep == ']' {
			return nil
		}
		if sep != ',' {
			return errInvalidSourceMap
		}
	}
}

func hashEligibleSourcesContent(ctx context.Context, src io.ReadSeeker, br *bufio.Reader, decodeBuf []byte, offset, limit int64, wanted map[int]struct{}) (map[int]sourceContentDigest, error) {
	s, err := newJSONStream(ctx, src, br, decodeBuf, offset, limit)
	if err != nil {
		return nil, err
	}
	if err := s.expectByte('['); err != nil {
		return nil, err
	}
	if err := s.skipWSNonEOF(); err != nil {
		return nil, err
	}
	if next, err := s.peekByte(); err != nil {
		return nil, err
	} else if next == ']' {
		_, err = s.readByte()
		return nil, err
	}

	digests := make(map[int]sourceContentDigest, len(wanted))
	hasher := sha256.New()
	index := 0
	for {
		if err := s.skipWSNonEOF(); err != nil {
			return nil, err
		}
		next, err := s.peekByte()
		if err != nil {
			return nil, err
		}
		_, need := wanted[index]
		if next == 'n' {
			if err := s.expectLiteral("null"); err != nil {
				return nil, err
			}
		} else if need {
			hasher.Reset()
			nonSpace := false
			if err := s.streamString(func(chunk []byte) error {
				_, _ = hasher.Write(chunk)
				if !nonSpace && hasNonSpace(chunk) {
					nonSpace = true
				}
				return nil
			}); err != nil {
				return nil, err
			}
			if nonSpace {
				digests[index] = sourceContentDigest{
					nonEmpty: true,
					sha256:   hex.EncodeToString(hasher.Sum(nil)),
				}
			}
		} else {
			if err := s.streamString(nil); err != nil {
				return nil, err
			}
		}
		index++
		if err := s.skipWSNonEOF(); err != nil {
			return nil, err
		}
		sep, err := s.readByte()
		if err != nil {
			return nil, err
		}
		if sep == ']' {
			return digests, nil
		}
		if sep != ',' {
			return nil, errInvalidSourceMap
		}
	}
}

func hasNonSpace(chunk []byte) bool {
	for len(chunk) > 0 {
		if chunk[0] < utf8.RuneSelf {
			switch chunk[0] {
			case ' ', '\t', '\n', '\v', '\f', '\r':
				chunk = chunk[1:]
				continue
			default:
				return true
			}
		}
		r, size := utf8.DecodeRune(chunk)
		if !unicode.IsSpace(r) {
			return true
		}
		chunk = chunk[size:]
	}
	return false
}

func (r *recorder) lineLengths(name string) ([]int, error) {
	file, err := r.root.Open(name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	lengths := []int{}
	length := 0
	reader := bufio.NewReaderSize(&contextReader{ctx: r.ctx, reader: file}, 64<<10)
	for {
		rune, size, err := reader.ReadRune()
		if errors.Is(err, io.EOF) {
			lengths = append(lengths, length)
			return lengths, nil
		}
		if err != nil {
			return nil, err
		}
		if rune == utf8.RuneError && size == 1 {
			return nil, fmt.Errorf("%w: generated JavaScript /%s has invalid UTF-8", errInvalidScript, name)
		}
		if rune == '\n' {
			lengths = append(lengths, length)
			length = 0
			if len(lengths) > maxGeneratedLines {
				return nil, fmt.Errorf("%w: generated JavaScript /%s has too many source-map lines", errInvalidScript, name)
			}
		} else {
			length += utf16.RuneLen(rune)
		}
	}
}

type vlqDecoder struct {
	count          int
	lengths        []int
	wanted         map[int]struct{}
	referenced     map[int]bool
	pending        *pendingMappings
	line           int
	column         int
	source         int
	originalLine   int
	originalColumn int
	values         [5]int
	fields         int
	decoded        int
	shift          int
	inVLQ          bool
	invalid        bool
}

const vlqAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

func (v *vlqDecoder) finishSegment() {
	if v.inVLQ {
		v.invalid = true
		return
	}
	if v.fields == 0 {
		return
	}
	if v.fields != 1 && v.fields != 4 && v.fields != 5 {
		v.invalid = true
		return
	}
	v.column += v.values[0]
	if v.column < 0 {
		v.invalid = true
		return
	}
	if v.fields != 1 {
		v.source += v.values[1]
		v.originalLine += v.values[2]
		v.originalColumn += v.values[3]
		if v.source < 0 || v.source >= v.count || v.originalLine < 0 || v.originalColumn < 0 {
			v.invalid = true
			return
		}
		if _, ok := v.wanted[v.source]; ok {
			if v.pending != nil && v.line <= maxGeneratedLines {
				v.pending.add(v.source, v.line, v.column)
				v.referenced[v.source] = true
			} else if v.line < len(v.lengths) && v.column < v.lengths[v.line] {
				v.referenced[v.source] = true
			}
		}
	}
	v.fields = 0
}

func (v *vlqDecoder) write(chunk []byte) {
	if v.invalid {
		return
	}
	for _, b := range chunk {
		switch b {
		case ';':
			v.finishSegment()
			if v.invalid {
				return
			}
			v.line++
			v.column = 0
		case ',':
			v.finishSegment()
			if v.invalid {
				return
			}
		default:
			digit := strings.IndexByte(vlqAlphabet, b)
			if digit < 0 || v.shift > 30 {
				v.invalid = true
				return
			}
			if !v.inVLQ {
				if v.fields == len(v.values) {
					v.invalid = true
					return
				}
				v.inVLQ = true
				v.decoded = 0
				v.shift = 0
			}
			v.decoded |= (digit & 31) << v.shift
			if digit&32 == 0 {
				number := v.decoded >> 1
				if v.decoded&1 != 0 {
					number = -number
				}
				v.values[v.fields] = number
				v.fields++
				v.inVLQ = false
				v.decoded = 0
				v.shift = 0
			} else {
				v.shift += 5
			}
		}
	}
}

func streamMappedSources(ctx context.Context, src io.ReadSeeker, br *bufio.Reader, decodeBuf []byte, offset, limit int64, count int, lengths []int, wanted map[int]struct{}, pending *pendingMappings) (map[int]bool, bool, error) {
	s, err := newJSONStream(ctx, src, br, decodeBuf, offset, limit)
	if err != nil {
		return nil, false, err
	}
	dec := vlqDecoder{
		count:      count,
		pending:    pending,
		lengths:    lengths,
		wanted:     wanted,
		referenced: make(map[int]bool, len(wanted)),
	}
	if err := s.streamString(func(chunk []byte) error {
		dec.write(chunk)
		if dec.invalid {
			return errInvalidVLQ
		}
		return nil
	}); err != nil {
		if errors.Is(err, errInvalidVLQ) {
			return nil, false, nil
		}
		return nil, false, err
	}
	dec.finishSegment()
	if dec.invalid {
		return nil, false, nil
	}
	return dec.referenced, true, nil
}
