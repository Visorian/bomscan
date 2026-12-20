package catalog

import (
	"bytes"
	"context"
	"debug/elf"
	"encoding/binary"
	"errors"
	"io"
)

// The Go linker puts the ELF section table near the start of the file.
// Keep the headers and the beginning of each section for debug/elf and
// debug/buildinfo. Only the normal parsers decide what is package evidence.
const elfPageSize = 64 << 10

var errELFPageMiss = errors.New("ELF metadata outside retained pages")

type elfPages struct {
	blocks map[int64][]byte
	missed bool
}

// goELFPages recognizes a little-endian ELF64 with a Go note and an early
// section table. At most 129 pages are retained regardless of executable size.
func goELFPages(first []byte) *elfPages {
	var h elf.Header64
	if _, err := binary.Decode(first, binary.LittleEndian, &h); err != nil ||
		h.Ident[elf.EI_CLASS] != byte(elf.ELFCLASS64) || h.Ident[elf.EI_DATA] != byte(elf.ELFDATA2LSB) ||
		h.Shoff > uint64(len(first)) || h.Shnum == 0 || h.Shnum > 64 || h.Shentsize != 64 {
		return nil
	}
	sections := make([]elf.Section64, h.Shnum)
	if _, err := binary.Decode(first[h.Shoff:], binary.LittleEndian, sections); err != nil {
		return nil
	}
	hasGoNote := false
	for _, s := range sections {
		if s.Type == uint32(elf.SHT_NOTE) && s.Off <= uint64(len(first)-16) &&
			bytes.Equal(first[s.Off+12:s.Off+16], []byte("Go\x00\x00")) {
			hasGoNote = true
			break
		}
	}
	if !hasGoNote {
		return nil
	}

	blocks := make(map[int64][]byte)
	for _, s := range sections {
		if s.Type != uint32(elf.SHT_NOBITS) && s.Size != 0 {
			// A section may start near the end of a page.
			idx := int64(s.Off / elfPageSize)
			blocks[idx], blocks[idx+1] = nil, nil
		}
	}
	blocks[0] = first
	return &elfPages{blocks: blocks}
}

func (p *elfPages) readRest(ctx context.Context, src io.Reader, size int64) error {
	discard := make([]byte, elfPageSize)
	for off := int64(elfPageSize); off < size; {
		if err := ctx.Err(); err != nil {
			return err
		}
		chunk := discard[:min(size-off, elfPageSize)]
		if _, keep := p.blocks[off/elfPageSize]; keep {
			chunk = make([]byte, len(chunk))
			p.blocks[off/elfPageSize] = chunk
		}
		if _, err := io.ReadFull(src, chunk); err != nil {
			return err
		}
		off += int64(len(chunk))
	}
	return nil
}

func (p *elfPages) ReadAt(buf []byte, off int64) (int, error) {
	n := 0
	for n < len(buf) {
		block := p.blocks[off/elfPageSize]
		start := off % elfPageSize
		if off < 0 || start >= int64(len(block)) {
			// inspectELF can ignore read errors for optional sections. Never
			// publish its findings if even one requested byte was unavailable.
			p.missed = true
			return n, io.EOF
		}
		k := copy(buf[n:], block[start:])
		n += k
		off += int64(k)
	}
	return n, nil
}
