package catalog

import (
	"bytes"
	"context"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
)

const (
	maxStreamELFScratchBytes = maxInMemELFBytes // 16 MiB total captured metadata budget
	maxStreamPHDRBytes       = 1 << 20
	maxStreamSHDRBytes       = 4 << 20
	maxStreamShstrtabBytes   = 2 << 20
	maxStreamBuildInfoBytes  = 4 << 20
	maxStreamNoteBytes       = 1 << 20
	maxStreamDepV0Bytes      = 12 << 20
	streamELFChunkBytes      = 256 << 10
	streamELFTailBytes       = 256 << 10
	maxStreamVersionMatches  = 1024
	maxStreamDotnetHits      = 16
	maxStreamBuildInfoBlobs  = 4
)

var (
	goBuildInfoMagic    = []byte("\xff Go buildinf:")
	goModInfoStartBytes = []byte("\x30\x77\xaf\x0c\x92\x74\x08\x02\x41\xe1\xc1\x07\xe6\xd6\x18\xe6")
	goModInfoEndBytes   = []byte("\xf9\x32\x43\x31\x86\x18\x20\x72\x00\x82\x42\x10\x41\x16\xd8\xf2")
	errMissingELFRange  = errors.New("ELF range not captured by streaming reader")
)

type capturedRange struct {
	off  int64
	data []byte
}

// sparseReaderAt serves captured byte ranges from a streamed ELF binary without
// holding the full file in memory. Reads past a captured prefix return a short
// read with io.EOF when the start is covered, matching debug/buildinfo.readDataInto;
// reads starting outside any captured range return errMissingELFRange.
type sparseReaderAt struct {
	size   int64
	ranges []capturedRange
}

func (s *sparseReaderAt) add(off int64, data []byte) {
	if len(data) == 0 || off < 0 {
		return
	}
	s.ranges = append(s.ranges, capturedRange{off: off, data: data})
}

func (s *sparseReaderAt) has(off, length int64) bool {
	if length <= 0 {
		return true
	}
	if off < 0 || off > s.size-length {
		return false
	}
	cur := off
	end := off + length
	for cur < end {
		advanced := false
		for _, r := range s.ranges {
			rEnd := r.off + int64(len(r.data))
			if r.off <= cur && cur < rEnd {
				cur = rEnd
				advanced = true
				break
			}
		}
		if !advanced {
			return false
		}
	}
	return true
}

func (s *sparseReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("negative offset")
	}
	if off >= s.size {
		return 0, io.EOF
	}
	want := len(p)
	if int64(want) > s.size-off {
		want = int(s.size - off)
	}
	copied := 0
	for copied < want {
		cur := off + int64(copied)
		found := false
		for _, r := range s.ranges {
			rEnd := r.off + int64(len(r.data))
			if r.off <= cur && cur < rEnd {
				n := copy(p[copied:want], r.data[cur-r.off:])
				copied += n
				found = true
				break
			}
		}
		if !found {
			if copied > 0 {
				return copied, io.EOF
			}
			return 0, errMissingELFRange
		}
	}
	if copied < len(p) {
		return copied, io.EOF
	}
	return copied, nil
}

type elfHeaderInfo struct {
	class     elf.Class
	order     binary.ByteOrder
	phoff     int64
	shoff     int64
	phentsize int
	phnum     int
	shentsize int
	shnum     int
	shstrndx  int
}

func parseELFHeaderInfo(hdr []byte, fileSize int64) (elfHeaderInfo, bool) {
	if len(hdr) < 64 || string(hdr[:4]) != "\x7fELF" {
		return elfHeaderInfo{}, false
	}
	var info elfHeaderInfo
	info.class = elf.Class(hdr[4])
	switch elf.Data(hdr[5]) {
	case elf.ELFDATA2LSB:
		info.order = binary.LittleEndian
	case elf.ELFDATA2MSB:
		info.order = binary.BigEndian
	default:
		return elfHeaderInfo{}, false
	}
	switch info.class {
	case elf.ELFCLASS32:
		info.phoff = int64(info.order.Uint32(hdr[28:32]))
		info.shoff = int64(info.order.Uint32(hdr[32:36]))
		info.phentsize = int(info.order.Uint16(hdr[42:44]))
		info.phnum = int(info.order.Uint16(hdr[44:46]))
		info.shentsize = int(info.order.Uint16(hdr[46:48]))
		info.shnum = int(info.order.Uint16(hdr[48:50]))
		info.shstrndx = int(info.order.Uint16(hdr[50:52]))
		if info.phnum == 0xffff || (info.shnum == 0 && info.shoff > 0) || info.shstrndx == int(elf.SHN_XINDEX) {
			return elfHeaderInfo{}, false
		}
		if info.phnum > 0 && info.phentsize < 32 {
			return elfHeaderInfo{}, false
		}
		if info.shnum > 0 && info.shentsize < 40 {
			return elfHeaderInfo{}, false
		}
	case elf.ELFCLASS64:
		phoff := info.order.Uint64(hdr[32:40])
		shoff := info.order.Uint64(hdr[40:48])
		if phoff > uint64(fileSize) || shoff > uint64(fileSize) {
			return elfHeaderInfo{}, false
		}
		info.phoff = int64(phoff)
		info.shoff = int64(shoff)
		info.phentsize = int(info.order.Uint16(hdr[54:56]))
		info.phnum = int(info.order.Uint16(hdr[56:58]))
		info.shentsize = int(info.order.Uint16(hdr[58:60]))
		info.shnum = int(info.order.Uint16(hdr[60:62]))
		info.shstrndx = int(info.order.Uint16(hdr[62:64]))
		if info.phnum == 0xffff || (info.shnum == 0 && info.shoff > 0) || info.shstrndx == int(elf.SHN_XINDEX) {
			return elfHeaderInfo{}, false
		}
		if info.phnum > 0 && info.phentsize < 56 {
			return elfHeaderInfo{}, false
		}
		if info.shnum > 0 && info.shentsize < 64 {
			return elfHeaderInfo{}, false
		}
	default:
		return elfHeaderInfo{}, false
	}
	return info, true
}

type plannedCapture struct {
	off  int64
	size int64
	kind string // "phdr", "shdr", "shstrtab", "note", "section"
	data []byte
	done bool
}

type sectionStub struct {
	typ    elf.SectionType
	offset int64
	size   int64
}

type progStub struct {
	typ    elf.ProgType
	flags  elf.ProgFlag
	offset int64
	vaddr  uint64
	filesz int64
}

type versionMatch struct {
	start int64
	end   int64
	ver   string
}

type inlineBuildInfoCapture struct {
	off    int64
	buf    []byte
	target int64 // 0 until header + varints determine exact total length
	done   bool
	failed bool
}

func (c *inlineBuildInfoCapture) feed(chunkOff int64, chunk []byte) {
	if c.done || c.failed {
		return
	}
	cEnd := chunkOff + int64(len(chunk))
	cur := c.off + int64(len(c.buf))
	if cEnd <= cur {
		return
	}
	start := max(chunkOff, cur)
	avail := chunk[start-chunkOff:]
	need := int64(maxStreamBuildInfoBytes) - int64(len(c.buf))
	if c.target > 0 {
		need = c.target - int64(len(c.buf))
	}
	if need <= 0 {
		c.done = true
		return
	}
	if int64(len(avail)) > need {
		avail = avail[:need]
	}
	c.buf = append(c.buf, avail...)
	c.advance()
}

func (c *inlineBuildInfoCapture) advance() {
	if len(c.buf) < 32 {
		return
	}
	if c.target == 0 {
		// Validate inline Go 1.18+ buildinfo header and compute exact length:
		// 32-byte header + varint(versLen) + vers + varint(modLen) + mod.
		if !bytes.HasPrefix(c.buf, goBuildInfoMagic) {
			c.failed = true
			return
		}
		ptrSize := c.buf[14]
		flags := c.buf[15]
		if (ptrSize != 4 && ptrSize != 8) || flags&0x02 == 0 {
			c.failed = true
			return
		}
		pos := 32
		vLen, n := binary.Uvarint(c.buf[pos:])
		if n == 0 {
			if len(c.buf)-pos >= binary.MaxVarintLen64 {
				c.failed = true
			}
			return
		}
		if n < 0 || vLen == 0 || vLen > 4096 {
			c.failed = true
			return
		}
		pos += n
		if uint64(len(c.buf)-pos) < vLen {
			return
		}
		pos += int(vLen)
		mLen, n := binary.Uvarint(c.buf[pos:])
		if n == 0 {
			if len(c.buf)-pos >= binary.MaxVarintLen64 {
				c.failed = true
			}
			return
		}
		if n < 0 || mLen > uint64(maxStreamBuildInfoBytes-pos-n) {
			c.failed = true
			return
		}
		pos += n
		total := int64(pos) + int64(mLen)
		if total > maxStreamBuildInfoBytes {
			c.failed = true
			return
		}
		c.target = total
	}
	if int64(len(c.buf)) >= c.target {
		c.buf = c.buf[:c.target]
		c.done = true
	}
}

type streamRingTail struct {
	buf   []byte
	start int64
	end   int64
}

func (t *streamRingTail) write(off int64, data []byte) {
	if len(data) == 0 {
		return
	}
	if len(data) >= streamELFTailBytes {
		t.buf = append(t.buf[:0], data[len(data)-streamELFTailBytes:]...)
		t.end = off + int64(len(data))
		t.start = t.end - int64(len(t.buf))
		return
	}
	if t.end != off {
		t.buf = t.buf[:0]
		t.start = off
	}
	t.buf = append(t.buf, data...)
	if len(t.buf) > streamELFTailBytes {
		drop := len(t.buf) - streamELFTailBytes
		copy(t.buf, t.buf[drop:])
		t.buf = t.buf[:streamELFTailBytes]
		t.start += int64(drop)
	}
	t.end = off + int64(len(data))
}

func (t *streamRingTail) slice(off, size int64) ([]byte, bool) {
	if size <= 0 || off < t.start || off+size > t.end {
		return nil, false
	}
	out := make([]byte, size)
	copy(out, t.buf[off-t.start:off-t.start+size])
	return out, true
}

type elfStreamScanner struct {
	filePath     string
	base         string
	size         int64
	isExecutable bool

	info   elfHeaderInfo
	sparse sparseReaderAt
	budget int64

	planned  []*plannedCapture
	progs    []progStub
	sections []sectionStub
	tail     streamRingTail

	// Early-section candidates (when shdr appeared before payloads).
	candidateSections []sectionStub

	// Streaming Go 1.18+ buildinfo captures when shdr is at the end of the file.
	activeBuildInfo []*inlineBuildInfoCapture
	goBlobs         []capturedRange
	sawPtrBuildInfo []int64

	// Streaming marker hits for non-Go executables.
	markers     []*regexp.Regexp
	verMatches  []versionMatch
	dotnetHits  []int64
	markerCarry []byte
	markerBase  int64
	dotnetCarry []byte
	dotnetBase  int64
}

func (s *elfStreamScanner) allocBudget(n int64) bool {
	if n < 0 || s.budget+n > maxStreamELFScratchBytes {
		return false
	}
	s.budget += n
	return true
}

func (s *elfStreamScanner) addPlan(off, size int64, kind string) bool {
	if size <= 0 || off < 0 || off > s.size-size {
		return false
	}
	for _, p := range s.planned {
		if p.off == off && p.size == size {
			return true
		}
	}
	if !s.allocBudget(size) {
		return false
	}
	s.planned = append(s.planned, &plannedCapture{
		off:  off,
		size: size,
		kind: kind,
		data: make([]byte, size),
	})
	return true
}

func (s *elfStreamScanner) captureFromTailOrPlan(off, size int64, kind string, chunkEnd int64) bool {
	if size <= 0 || off < 0 || off > s.size-size {
		return false
	}
	if s.sparse.has(off, size) {
		return true
	}
	if off+size <= chunkEnd {
		if buf, ok := s.tail.slice(off, size); ok && s.allocBudget(size) {
			s.sparse.add(off, buf)
			return true
		}
		return false
	}
	if !s.addPlan(off, size, kind) {
		return false
	}
	if off < chunkEnd {
		p := s.planned[len(s.planned)-1]
		if pre, ok := s.tail.slice(off, chunkEnd-off); ok {
			copy(p.data, pre)
		}
	}
	return true
}

func (s *elfStreamScanner) parseProgramHeaders(data []byte, chunkEnd int64) {
	order := s.info.order
	for i := range s.info.phnum {
		off := i * s.info.phentsize
		if off+s.info.phentsize > len(data) {
			break
		}
		var p progStub
		if s.info.class == elf.ELFCLASS64 {
			p.typ = elf.ProgType(order.Uint32(data[off : off+4]))
			p.flags = elf.ProgFlag(order.Uint32(data[off+4 : off+8]))
			p.offset = int64(order.Uint64(data[off+8 : off+16]))
			p.vaddr = order.Uint64(data[off+16 : off+24])
			p.filesz = int64(order.Uint64(data[off+32 : off+40]))
		} else {
			p.typ = elf.ProgType(order.Uint32(data[off : off+4]))
			p.offset = int64(order.Uint32(data[off+4 : off+8]))
			p.vaddr = uint64(order.Uint32(data[off+8 : off+12]))
			p.filesz = int64(order.Uint32(data[off+16 : off+20]))
			p.flags = elf.ProgFlag(order.Uint32(data[off+24 : off+28]))
		}
		if p.offset < 0 || p.filesz < 0 || p.offset > s.size-p.filesz {
			continue
		}
		s.progs = append(s.progs, p)
		if p.typ == elf.PT_NOTE && p.filesz > 0 && p.filesz <= maxStreamNoteBytes {
			s.captureFromTailOrPlan(p.offset, p.filesz, "note", chunkEnd)
		}
	}
}

func (s *elfStreamScanner) parseSectionHeaders(data []byte, chunkEnd int64) {
	order := s.info.order
	s.sections = make([]sectionStub, 0, s.info.shnum)
	for i := range s.info.shnum {
		off := i * s.info.shentsize
		if off+s.info.shentsize > len(data) {
			break
		}
		var sec sectionStub
		if s.info.class == elf.ELFCLASS64 {
			sec.typ = elf.SectionType(order.Uint32(data[off+4 : off+8]))
			sec.offset = int64(order.Uint64(data[off+24 : off+32]))
			sec.size = int64(order.Uint64(data[off+32 : off+40]))
		} else {
			sec.typ = elf.SectionType(order.Uint32(data[off+4 : off+8]))
			sec.offset = int64(order.Uint32(data[off+16 : off+20]))
			sec.size = int64(order.Uint32(data[off+20 : off+24]))
		}
		s.sections = append(s.sections, sec)
	}
	if s.info.shstrndx >= 0 && s.info.shstrndx < len(s.sections) {
		shstr := s.sections[s.info.shstrndx]
		if shstr.size > 0 && shstr.size <= maxStreamShstrtabBytes {
			s.captureFromTailOrPlan(shstr.offset, shstr.size, "shstrtab", chunkEnd)
		}
	}
	for _, sec := range s.sections {
		if sec.size <= 0 || sec.offset < 0 || sec.offset > s.size-sec.size {
			continue
		}
		if sec.typ == elf.SHT_NOTE && sec.size <= maxStreamNoteBytes {
			s.captureFromTailOrPlan(sec.offset, sec.size, "note", chunkEnd)
		}
		if sec.typ == elf.SHT_PROGBITS && sec.size <= maxStreamDepV0Bytes {
			if sec.offset >= chunkEnd {
				s.candidateSections = append(s.candidateSections, sec)
			} else if probeLen := min(sec.size, int64(len(goBuildInfoMagic))); sec.offset+probeLen <= chunkEnd {
				if head, ok := s.tail.slice(sec.offset, probeLen); ok {
					isZlib := len(head) >= 2 && head[0] == 0x78 && (int(head[0])*256+int(head[1]))%31 == 0
					isBuildInfo := len(head) >= len(goBuildInfoMagic) && bytes.HasPrefix(head, goBuildInfoMagic)
					if (isBuildInfo && sec.size <= maxStreamBuildInfoBytes) || (isZlib && sec.size <= maxStreamDepV0Bytes) {
						s.captureFromTailOrPlan(sec.offset, sec.size, "section", chunkEnd)
					}
				}
			} else {
				s.candidateSections = append(s.candidateSections, sec)
			}
		}
	}
}

func (s *elfStreamScanner) inLoadSegment(off int64) (progStub, bool) {
	for _, p := range s.progs {
		if p.typ == elf.PT_LOAD && p.offset <= off && off < p.offset+p.filesz {
			return p, true
		}
	}
	return progStub{}, false
}

func (s *elfStreamScanner) scanChunk(chunkOff int64, chunk []byte) {
	chunkEnd := chunkOff + int64(len(chunk))

	// Update rolling tail buffer first so .shstrtab or section prefixes in the
	// current chunk are immediately readable when section headers complete.
	s.tail.write(chunkOff, chunk)

	// Check early-known section starts once enough prefix bytes have arrived
	// to recognize .go.buildinfo or zlib (.dep-v0), even across chunk boundaries.
	if len(s.candidateSections) > 0 {
		remaining := s.candidateSections[:0]
		for _, sec := range s.candidateSections {
			if sec.offset+sec.size <= chunkOff {
				continue
			}
			probeLen := min(sec.size, int64(len(goBuildInfoMagic)))
			if chunkEnd < sec.offset+probeLen {
				remaining = append(remaining, sec)
				continue
			}
			head, ok := s.tail.slice(sec.offset, probeLen)
			if !ok {
				continue
			}
			isZlib := len(head) >= 2 && head[0] == 0x78 && (int(head[0])*256+int(head[1]))%31 == 0
			isBuildInfo := len(head) >= len(goBuildInfoMagic) && bytes.HasPrefix(head, goBuildInfoMagic)
			if (isBuildInfo && sec.size <= maxStreamBuildInfoBytes) || (isZlib && sec.size <= maxStreamDepV0Bytes) {
				if sec.offset+sec.size <= chunkEnd {
					if full, ok := s.tail.slice(sec.offset, sec.size); ok && s.allocBudget(sec.size) {
						s.sparse.add(sec.offset, full)
					}
				} else if s.addPlan(sec.offset, sec.size, "section") {
					// Backfill any prefix bytes that arrived in an earlier chunk.
					p := s.planned[len(s.planned)-1]
					if sec.offset < chunkOff {
						if pre, ok := s.tail.slice(sec.offset, chunkOff-sec.offset); ok {
							copy(p.data, pre)
						}
					}
				}
			}
		}
		s.candidateSections = remaining
	}

	// Fill any planned exact captures overlapping this chunk.
	var completed []*plannedCapture
	for _, p := range s.planned {
		if p.done {
			continue
		}
		pEnd := p.off + p.size
		if chunkEnd <= p.off || chunkOff >= pEnd {
			continue
		}
		start := max(chunkOff, p.off)
		end := min(chunkEnd, pEnd)
		copy(p.data[start-p.off:end-p.off], chunk[start-chunkOff:end-chunkOff])
		if end == pEnd {
			p.done = true
			s.sparse.add(p.off, p.data)
			completed = append(completed, p)
		}
	}
	for _, p := range completed {
		switch p.kind {
		case "phdr":
			s.parseProgramHeaders(p.data, chunkEnd)
		case "shdr":
			s.parseSectionHeaders(p.data, chunkEnd)
		}
	}

	// Feed active streaming Go buildinfo captures.
	if len(s.activeBuildInfo) > 0 {
		kept := s.activeBuildInfo[:0]
		for _, cap := range s.activeBuildInfo {
			cap.feed(chunkOff, chunk)
			if cap.done {
				if len(s.goBlobs) < maxStreamBuildInfoBlobs && s.allocBudget(int64(len(cap.buf))) {
					s.goBlobs = append(s.goBlobs, capturedRange{off: cap.off, data: cap.buf})
					s.sparse.add(cap.off, cap.buf)
				}
				continue
			}
			if !cap.failed {
				kept = append(kept, cap)
			}
		}
		s.activeBuildInfo = kept
	}

	// Scan for aligned Go buildinfo headers inside PT_LOAD segments (covers
	// external-linker layouts where section headers appear at EOF).
	if len(s.goBlobs)+len(s.activeBuildInfo) < maxStreamBuildInfoBlobs {
		search := chunk
		baseOff := chunkOff
		for len(search) >= len(goBuildInfoMagic) {
			idx := bytes.Index(search, goBuildInfoMagic)
			if idx < 0 {
				break
			}
			absOff := baseOff + int64(idx)
			if prog, ok := s.inLoadSegment(absOff); ok && (prog.vaddr+uint64(absOff-prog.offset))%16 == 0 {
				if idx+16 <= len(search) {
					ptrSize := search[idx+14]
					flags := search[idx+15]
					if (ptrSize == 4 || ptrSize == 8) && flags&0x02 == 0 {
						if len(s.sawPtrBuildInfo) < 16 {
							s.sawPtrBuildInfo = append(s.sawPtrBuildInfo, absOff)
						}
					}
				}
				if !s.sparse.has(absOff, 32) {
					cap := &inlineBuildInfoCapture{off: absOff}
					cap.feed(chunkOff, chunk)
					if cap.done {
						if s.allocBudget(int64(len(cap.buf))) {
							s.goBlobs = append(s.goBlobs, capturedRange{off: cap.off, data: cap.buf})
							s.sparse.add(cap.off, cap.buf)
						}
					} else if !cap.failed {
						s.activeBuildInfo = append(s.activeBuildInfo, cap)
					}
				}
			}
			step := idx + 1
			search = search[step:]
			baseOff += int64(step)
		}
	}

	// Scan executable chunks for .NET single-file signature and node/bun markers.
	if s.isExecutable {
		if len(s.dotnetHits) < maxStreamDotnetHits {
			window := append(s.dotnetCarry, chunk...)
			winOff := s.dotnetBase
			if len(s.dotnetCarry) == 0 {
				winOff = chunkOff
			}
			search := window
			off := winOff
			for len(search) >= len(dotnetBundleSig) && len(s.dotnetHits) < maxStreamDotnetHits {
				idx := bytes.Index(search, dotnetBundleSig)
				if idx < 0 {
					break
				}
				hit := off + int64(idx)
				if len(s.dotnetHits) == 0 || s.dotnetHits[len(s.dotnetHits)-1] != hit {
					s.dotnetHits = append(s.dotnetHits, hit)
				}
				search = search[idx+1:]
				off += int64(idx + 1)
			}
			keep := min(len(window), len(dotnetBundleSig)-1)
			s.dotnetCarry = append(s.dotnetCarry[:0], window[len(window)-keep:]...)
			s.dotnetBase = chunkEnd - int64(keep)
		}
		if len(s.markers) > 0 && len(s.verMatches) < maxStreamVersionMatches {
			window := append(s.markerCarry, chunk...)
			winOff := s.markerBase
			if len(s.markerCarry) == 0 {
				winOff = chunkOff
			}
			for _, marker := range s.markers {
				for _, m := range marker.FindAllSubmatchIndex(window, -1) {
					if len(s.verMatches) >= maxStreamVersionMatches {
						break
					}
					start := winOff + int64(m[0])
					end := winOff + int64(m[1])
					ver := string(window[m[2]:m[3]])
					dup := false
					for _, prev := range s.verMatches {
						if prev.start == start && prev.end == end {
							dup = true
							break
						}
					}
					if !dup {
						s.verMatches = append(s.verMatches, versionMatch{start: start, end: end, ver: ver})
					}
				}
			}
			keep := min(len(window), 128)
			s.markerCarry = append(s.markerCarry[:0], window[len(window)-keep:]...)
			s.markerBase = chunkEnd - int64(keep)
		}
	}
}

// inspectELFStream inspects a large ELF binary sequentially in bounded memory
// (never allocating the full file size). Supported large ELF binaries (Go 1.18+
// inline buildinfo, Rust cargo-auditable within the scratch budget, FDO notes,
// and node/bun runtime binaries) match inspectELF output identically. Oversized
// binaries requiring random access into uncaptured sections fail closed.
func inspectELFStream(ctx context.Context, filePath string, r io.Reader, size int64, isExecutable bool) ([]Finding, error) {
	if size < 64 {
		if _, err := io.Copy(io.Discard, io.LimitReader(r, max(size, 0))); err != nil {
			return nil, err
		}
		return nil, nil
	}
	var hdr [64]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	info, ok := parseELFHeaderInfo(hdr[:], size)
	if !ok {
		if err := discardStream(ctx, r, size-64); err != nil {
			return nil, err
		}
		return nil, nil
	}

	base := path.Base(filePath)
	sc := &elfStreamScanner{
		filePath:     filePath,
		base:         base,
		size:         size,
		isExecutable: isExecutable,
		info:         info,
		sparse:       sparseReaderAt{size: size},
	}
	sc.sparse.add(0, hdr[:])
	sc.budget = 64
	if isExecutable {
		switch base {
		case "node":
			sc.markers = nodeVersions
		case "bun":
			sc.markers = bunVersions
		}
	}

	if info.phnum > 0 {
		phSize := int64(info.phnum) * int64(info.phentsize)
		if phSize > maxStreamPHDRBytes {
			return nil, fmt.Errorf("%s: ELF program headers (%d bytes) exceed streaming limit", filePath, phSize)
		}
		if info.phoff >= 64 {
			sc.addPlan(info.phoff, phSize, "phdr")
		} else if info.phoff+phSize <= 64 {
			sc.parseProgramHeaders(hdr[info.phoff:info.phoff+phSize], 64)
		}
	}
	if info.shnum > 0 {
		shSize := int64(info.shnum) * int64(info.shentsize)
		if shSize > maxStreamSHDRBytes {
			return nil, fmt.Errorf("%s: ELF section headers (%d bytes) exceed streaming limit", filePath, shSize)
		}
		if info.shoff >= 64 {
			sc.addPlan(info.shoff, shSize, "shdr")
		}
	}

	sc.tail.write(0, hdr[:])
	buf := make([]byte, streamELFChunkBytes)
	pos := int64(64)
	for pos < size {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		want := min(size-pos, int64(len(buf)))
		n, err := io.ReadFull(r, buf[:want])
		if err != nil {
			return nil, err
		}
		sc.scanChunk(pos, buf[:n])
		pos += int64(n)
	}

	if info.shnum > 0 && info.shstrndx >= 0 && info.shstrndx < len(sc.sections) {
		shstr := sc.sections[info.shstrndx]
		if shstr.size > 0 && !sc.sparse.has(shstr.offset, shstr.size) {
			return nil, fmt.Errorf("%s: ELF section string table cannot be inspected in bounded browser memory", filePath)
		}
	}

	ef, err := elf.NewFile(&sc.sparse)
	if err != nil {
		if errors.Is(err, errMissingELFRange) {
			return nil, fmt.Errorf("%s: ELF headers exceed streaming browser bounds", filePath)
		}
		return nil, nil
	}

	var findings []Finding

	// 1. Go module buildinfo.
	buildSec := ef.Section(".go.buildinfo")
	isGo := buildSec != nil || ef.Section(".gopclntab") != nil
	if isGo {
		if buildSec != nil && buildSec.Size > 0 {
			for _, ptrOff := range sc.sawPtrBuildInfo {
				if uint64(ptrOff) >= buildSec.Offset && uint64(ptrOff) < buildSec.Offset+buildSec.Size {
					return nil, fmt.Errorf("%s: pre-Go-1.18 pointer buildinfo exceeds browser in-memory ELF limit", filePath)
				}
			}
			if !sc.sparse.has(int64(buildSec.Offset), min(int64(buildSec.Size), 32)) {
				return nil, fmt.Errorf("%s: .go.buildinfo (%d bytes) exceeds streaming browser bounds", filePath, buildSec.Size)
			}
		}
		goFindings, helmVersion := parseGoBuildInfo(filePath, &sc.sparse)
		if len(goFindings) == 0 && buildSec != nil && buildSec.Size >= 32 {
			// Verify whether .go.buildinfo actually contained Go buildinfo magic
			// that could not be read due to an uncaptured section/range.
			var check [32]byte
			if n, rerr := sc.sparse.ReadAt(check[:], int64(buildSec.Offset)); rerr == nil && n == 32 && bytes.HasPrefix(check[:], goBuildInfoMagic) {
				return nil, fmt.Errorf("%s: .go.buildinfo (%d bytes) requires unsupported random access in browser mode", filePath, buildSec.Size)
			}
		}
		findings = append(findings, goFindings...)
		if base == "helm" && helmVersion != "" {
			findings = append(findings, Finding{
				Path:         filePath,
				Type:         "library",
				Ecosystem:    "golang",
				PackageType:  "go-module",
				FoundBy:      "binary-classifier-cataloger",
				Name:         "helm",
				Version:      helmVersion,
				PURLOverride: "pkg:golang/helm.sh/helm@" + purlVersionEscape(helmVersion),
			})
		}
	}

	// 2. Rust cargo-auditable (.dep-v0).
	if depSec := ef.Section(".dep-v0"); depSec != nil && depSec.Size > 0 && depSec.Size <= 32<<20 {
		if !sc.sparse.has(int64(depSec.Offset), int64(depSec.Size)) {
			return nil, fmt.Errorf("%s: .dep-v0 (%d bytes) exceeds streaming browser bounds", filePath, depSec.Size)
		}
		findings = append(findings, parseRustAuditable(filePath, depSec)...)
	}

	// 3. FDO ELF package notes.
	for _, sec := range ef.Sections {
		if sec.Type == elf.SHT_NOTE && sec.Size > 0 && sec.Size <= 1<<20 && sec.Name == ".note.package" {
			if !sc.sparse.has(int64(sec.Offset), int64(sec.Size)) {
				return nil, fmt.Errorf("%s: .note.package (%d bytes) exceeds streaming browser bounds", filePath, sec.Size)
			}
		}
	}
	noteFindings := parseELFPackageNotes(filePath, ef)
	if len(noteFindings) > 0 {
		// parseELFPackageNotes ignores ImportedLibraries errors; ensure we don't
		// silently drop so: dependencies if dynamic sections weren't captured.
		if _, err := ef.ImportedLibraries(); errors.Is(err, errMissingELFRange) {
			return nil, fmt.Errorf("%s: ELF dynamic library table exceeds streaming browser bounds", filePath)
		}
		findings = append(findings, noteFindings...)
	}

	// 4. .NET single-file bundle check (fail closed if signature found).
	if isExecutable && !isGo && size > 1<<20 && len(sc.dotnetHits) > 0 {
		for _, secName := range []string{".data", ".rodata"} {
			sec := ef.Section(secName)
			if sec == nil || sec.Size < 40 || sec.Size > 32<<20 {
				continue
			}
			secStart := int64(sec.Offset)
			secEnd := secStart + int64(sec.Size)
			for _, hit := range sc.dotnetHits {
				if hit >= secStart+8 && hit+int64(len(dotnetBundleSig)) <= secEnd {
					return nil, fmt.Errorf("%s: .NET single-file bundle exceeds browser in-memory ELF limit", filePath)
				}
			}
		}
	}

	// 5. Targeted runtime binary classifiers (node, bun).
	if isExecutable && !isGo && len(sc.verMatches) > 0 {
		slices.SortFunc(sc.verMatches, func(a, b versionMatch) int {
			if a.start < b.start {
				return -1
			}
			if a.start > b.start {
				return 1
			}
			return 0
		})
		if ver := matchStreamVersionSection(ef, sc.verMatches); ver != "" {
			findings = append(findings, Finding{
				Path:        filePath,
				Type:        "application",
				Ecosystem:   "generic",
				PackageType: "binary",
				FoundBy:     "binary-classifier-cataloger",
				Name:        base,
				Version:     ver,
			})
		}
	}

	return findings, nil
}

func matchStreamVersionSection(ef *elf.File, matches []versionMatch) string {
	for _, secName := range []string{".rodata", ".data.rel.ro", ".data"} {
		sec := ef.Section(secName)
		if sec == nil || sec.Size == 0 || sec.Size > 128<<20 {
			continue
		}
		secStart := int64(sec.Offset)
		secEnd := secStart + int64(sec.Size)
		for _, m := range matches {
			if m.start >= secStart && m.end <= secEnd {
				return m.ver
			}
		}
	}
	return ""
}

func discardStream(ctx context.Context, r io.Reader, remaining int64) error {
	buf := make([]byte, min(max(remaining, 0), streamELFChunkBytes))
	for remaining > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		want := min(remaining, int64(len(buf)))
		n, err := io.ReadFull(r, buf[:want])
		if err != nil {
			return err
		}
		remaining -= int64(n)
	}
	return nil
}
