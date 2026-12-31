// Package shim implements SBOM-mode compiler/toolchain shims that accelerate
// container builds while preserving exact SBOM accuracy. If a command needs a
// program that a shim did not compile, the engine builds it with the compiler.
package shim

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"runtime"
	"runtime/debug"
	"strings"
)

const (
	goBuildInfoSection = ".go.buildinfo"
	goBuildInfoMagic   = "\xff Go buildinf:"
	// Official cmd/go/internal/modload.infoStart and infoEnd framing sentinels (16 bytes each).
	goModInfoStart = "\x30\x77\xaf\x0c\x92\x74\x08\x02\x41\xe1\xc1\x07\xe6\xd6\x18\xe6"
	goModInfoEnd   = "\xf9\x32\x43\x31\x86\x18\x20\x72\x00\x82\x42\x10\x41\x16\xd8\xf2"
	stubBaseVAddr  = uint64(0x400000)
	stubPageSize   = uint64(0x1000)
)

// encodeGoBuildInfoELF returns a stub whose .go.buildinfo section is a genuine
// Go 1.18+ inline section readable by Go stdlib debug/buildinfo.Read, Syft, and
// Bomscan's native cataloger.
func encodeGoBuildInfoELF(info *debug.BuildInfo, execPath, runID, goarch string) ([]byte, error) {
	return encodeStubELF(goBuildInfoSection, encodeGoBuildInfoSection(info), execPath, runID, goarch)
}

// encodeStubELF returns a minimal executable ELF64 binary for goarch
// ("amd64" or "arm64") containing:
//  1. The named data section.
//  2. A tiny Linux execve trampoline at _start that invokes
//     execPath __shim started runID <orig_argv...> if the stub is ever
//     executed during the build.
func encodeStubELF(section string, data []byte, execPath, runID, goarch string) ([]byte, error) {
	if goarch == "" {
		goarch = runtime.GOARCH
	}
	var machine elf.Machine
	switch goarch {
	case "amd64":
		machine = elf.EM_X86_64
	case "arm64":
		machine = elf.EM_AARCH64
	default:
		return nil, fmt.Errorf("unsupported ELF stub arch %q", goarch)
	}

	// Layout:
	//   [0x0000 .. ] Segment 0 (PT_LOAD PF_R|PF_X, file off 0, vaddr 0x400000):
	//     - ELF64 header (64 bytes)
	//     - 2 Program headers (2 * 56 = 112 bytes)
	//     - _start machine code
	//     - NUL-terminated strings: execPath, "__shim", "started", runID
	//   [0x1000 .. ] Segment 1 (PT_LOAD PF_R|PF_W, file off 0x1000, vaddr 0x401000):
	//     - data section payload
	//   [aligned  ] .shstrtab + Section headers (4 entries: NULL, .text, data section, .shstrtab)
	const (
		ehdrSize = 64
		phdrSize = 56
		phdrNum  = 2
		codeOff  = ehdrSize + phdrSize*phdrNum // 176 (0xb0)
	)

	// Prepare string table right after code (aligned to 8 bytes).
	// Measure max code size first so string offsets are known.
	const maxCodeSize = 128
	strBaseOff := uint64(codeOff + maxCodeSize)
	strBuf := &bytes.Buffer{}
	appendStr := func(s string) uint64 {
		off := strBaseOff + uint64(strBuf.Len())
		strBuf.WriteString(s)
		strBuf.WriteByte(0)
		return stubBaseVAddr + off
	}
	vaddrExec := appendStr(execPath)
	vaddrShim := appendStr("__shim")
	vaddrStarted := appendStr("started")
	vaddrRunID := appendStr(runID)

	var code []byte
	switch goarch {
	case "amd64":
		code = buildAMD64Trampoline(vaddrExec, vaddrShim, vaddrStarted, vaddrRunID)
	case "arm64":
		code = buildARM64Trampoline(stubBaseVAddr+codeOff, vaddrExec, vaddrShim, vaddrStarted, vaddrRunID)
	}
	if len(code) > maxCodeSize {
		return nil, fmt.Errorf("trampoline code size %d exceeds reserve %d", len(code), maxCodeSize)
	}

	seg0End := strBaseOff + uint64(strBuf.Len())
	dataFileOff := alignUp(seg0End, stubPageSize)
	dataVAddr := stubBaseVAddr + dataFileOff
	dataSize := uint64(len(data))

	shstrtab := []byte("\x00.text\x00" + section + "\x00.shstrtab\x00")
	shstrOff := alignUp(dataFileOff+dataSize, 8)
	shdrOff := alignUp(shstrOff+uint64(len(shstrtab)), 8)

	const (
		shdrSize = 64
		shdrNum  = 4
	)
	totalSize := shdrOff + shdrSize*shdrNum
	buf := make([]byte, totalSize)
	le := binary.LittleEndian

	// 1. ELF64 header.
	copy(buf[0:4], []byte{0x7f, 'E', 'L', 'F'})
	buf[4] = byte(elf.ELFCLASS64)
	buf[5] = byte(elf.ELFDATA2LSB)
	buf[6] = byte(elf.EV_CURRENT)
	buf[7] = byte(elf.ELFOSABI_NONE)
	le.PutUint16(buf[16:18], uint16(elf.ET_EXEC))
	le.PutUint16(buf[18:20], uint16(machine))
	le.PutUint32(buf[20:24], uint32(elf.EV_CURRENT))
	le.PutUint64(buf[24:32], stubBaseVAddr+codeOff) // e_entry
	le.PutUint64(buf[32:40], ehdrSize)              // e_phoff
	le.PutUint64(buf[40:48], shdrOff)               // e_shoff
	le.PutUint32(buf[48:52], 0)                     // e_flags
	le.PutUint16(buf[52:54], ehdrSize)              // e_ehsize
	le.PutUint16(buf[54:56], phdrSize)              // e_phentsize
	le.PutUint16(buf[56:58], phdrNum)               // e_phnum
	le.PutUint16(buf[58:60], shdrSize)              // e_shentsize
	le.PutUint16(buf[60:62], shdrNum)               // e_shnum
	le.PutUint16(buf[62:64], 3)                     // e_shstrndx (.shstrtab)

	// 2. Program headers.
	writePhdr := func(idx int, ptype elf.ProgType, flags elf.ProgFlag, off, vaddr, filesz, memsz, align uint64) {
		p := buf[ehdrSize+idx*phdrSize:]
		le.PutUint32(p[0:4], uint32(ptype))
		le.PutUint32(p[4:8], uint32(flags))
		le.PutUint64(p[8:16], off)
		le.PutUint64(p[16:24], vaddr)
		le.PutUint64(p[24:32], vaddr)
		le.PutUint64(p[32:40], filesz)
		le.PutUint64(p[40:48], memsz)
		le.PutUint64(p[48:56], align)
	}
	writePhdr(0, elf.PT_LOAD, elf.PF_R|elf.PF_X, 0, stubBaseVAddr, seg0End, seg0End, stubPageSize)
	writePhdr(1, elf.PT_LOAD, elf.PF_R|elf.PF_W, dataFileOff, dataVAddr, dataSize, dataSize, stubPageSize)

	// 3. Code & strings in segment 0.
	copy(buf[codeOff:], code)
	copy(buf[strBaseOff:], strBuf.Bytes())

	// 4. Data section in segment 1.
	copy(buf[dataFileOff:], data)

	// 5. .shstrtab.
	copy(buf[shstrOff:], shstrtab)

	// 6. Section headers.
	writeShdr := func(idx int, nameOff uint32, stype elf.SectionType, flags elf.SectionFlag, addr, off, size, align uint64) {
		s := buf[shdrOff+uint64(idx*shdrSize):]
		le.PutUint32(s[0:4], nameOff)
		le.PutUint32(s[4:8], uint32(stype))
		le.PutUint64(s[8:16], uint64(flags))
		le.PutUint64(s[16:24], addr)
		le.PutUint64(s[24:32], off)
		le.PutUint64(s[32:40], size)
		le.PutUint32(s[40:44], 0)
		le.PutUint32(s[44:48], 0)
		le.PutUint64(s[48:56], align)
		le.PutUint64(s[56:64], 0)
	}
	// [0] SHT_NULL (already zeroed)
	// [1] .text (nameOff = 1)
	// It includes the strings, because strip clears what no section covers.
	writeShdr(1, 1, elf.SHT_PROGBITS, elf.SHF_ALLOC|elf.SHF_EXECINSTR, stubBaseVAddr+codeOff, codeOff, seg0End-codeOff, 16)
	// [2] data section (nameOff = 7)
	writeShdr(2, 7, elf.SHT_PROGBITS, elf.SHF_ALLOC|elf.SHF_WRITE, dataVAddr, dataFileOff, dataSize, 16)
	// [3] .shstrtab (after the data section name and its NUL)
	writeShdr(3, uint32(7+len(section)+1), elf.SHT_STRTAB, 0, 0, shstrOff, uint64(len(shstrtab)), 1)

	return buf, nil
}

func encodeGoBuildInfoSection(info *debug.BuildInfo) []byte {
	var out bytes.Buffer
	// 32-byte Go 1.18+ buildinfo header:
	//   [0:14]  "\xff Go buildinf:"
	//   [14]    ptrSize (8)
	//   [15]    flags (0x02 = little-endian + inline varint strings)
	//   [16:32] zero bytes (unused when flags&0x2 != 0)
	var hdr [32]byte
	copy(hdr[0:14], goBuildInfoMagic)
	hdr[14] = 8
	hdr[15] = 0x02
	out.Write(hdr[:])

	writeVarintString := func(s string) {
		var tmp [binary.MaxVarintLen64]byte
		n := binary.PutUvarint(tmp[:], uint64(len(s)))
		out.Write(tmp[:n])
		out.WriteString(s)
	}
	modBody := info.String()
	if !strings.HasSuffix(modBody, "\n") {
		modBody += "\n"
	}
	writeVarintString(info.GoVersion)
	writeVarintString(goModInfoStart + modBody + goModInfoEnd)
	return out.Bytes()
}

func alignUp(v, align uint64) uint64 {
	if align == 0 {
		return v
	}
	rem := v % align
	if rem == 0 {
		return v
	}
	return v + (align - rem)
}

func buildAMD64Trampoline(vaddrExec, vaddrShim, vaddrStarted, vaddrRunID uint64) []byte {
	var b bytes.Buffer
	putU64 := func(v uint64) {
		var tmp [8]byte
		binary.LittleEndian.PutUint64(tmp[:], v)
		b.Write(tmp[:])
	}
	// mov rcx, [rsp]              ; argc
	b.Write([]byte{0x48, 0x8b, 0x0c, 0x24})
	// lea rdx, [rsp + rcx*8 + 16] ; envp
	b.Write([]byte{0x48, 0x8d, 0x54, 0xcc, 0x10})
	// movabs rax, vaddrRunID ; mov [rsp], rax (overwrite argc slot)
	b.Write([]byte{0x48, 0xb8})
	putU64(vaddrRunID)
	b.Write([]byte{0x48, 0x89, 0x04, 0x24})
	// movabs rax, vaddrStarted ; push rax
	b.Write([]byte{0x48, 0xb8})
	putU64(vaddrStarted)
	b.WriteByte(0x50)
	// movabs rax, vaddrShim ; push rax
	b.Write([]byte{0x48, 0xb8})
	putU64(vaddrShim)
	b.WriteByte(0x50)
	// movabs rax, vaddrExec ; push rax
	b.Write([]byte{0x48, 0xb8})
	putU64(vaddrExec)
	b.WriteByte(0x50)
	// mov rsi, rsp                ; argv = [exec, "__shim", "started", runID, orig_argv...]
	b.Write([]byte{0x48, 0x89, 0xe6})
	// mov rdi, [rsp]              ; filename = exec
	b.Write([]byte{0x48, 0x8b, 0x3c, 0x24})
	// mov eax, 59                 ; SYS_execve
	b.Write([]byte{0xb8, 0x3b, 0x00, 0x00, 0x00})
	// syscall
	b.Write([]byte{0x0f, 0x05})
	// Fallback exit(127): mov edi, 127; mov eax, 60; syscall
	b.Write([]byte{0xbf, 0x7f, 0x00, 0x00, 0x00})
	b.Write([]byte{0xb8, 0x3c, 0x00, 0x00, 0x00})
	b.Write([]byte{0x0f, 0x05})
	return b.Bytes()
}

func buildARM64Trampoline(pcBase, vaddrExec, vaddrShim, vaddrStarted, vaddrRunID uint64) []byte {
	var b bytes.Buffer
	emit := func(insn uint32) {
		var tmp [4]byte
		binary.LittleEndian.PutUint32(tmp[:], insn)
		b.Write(tmp[:])
	}
	// adr Xd, target: offset = target - currentPC (signed 21-bit)
	emitAdr := func(rd uint32, target uint64) {
		curPC := pcBase + uint64(b.Len())
		diff := int64(target) - int64(curPC)
		immlo := uint32(diff&0x3) << 29
		immhi := uint32((diff>>2)&0x7ffff) << 5
		emit(0x10000000 | immlo | immhi | (rd & 0x1f))
	}
	// ldr x3, [sp]               ; argc
	emit(0xf94003e3)
	// add x2, sp, x3, lsl #3     ; sp + argc*8
	emit(0x8b236fe2)
	// add x2, x2, #16            ; envp
	emit(0x91004042)
	// adr x0, exec; adr x4, shim; adr x5, started; adr x6, runID
	emitAdr(0, vaddrExec)
	emitAdr(4, vaddrShim)
	emitAdr(5, vaddrStarted)
	emitAdr(6, vaddrRunID)
	// sub sp, sp, #32            ; keep 16-byte stack alignment
	emit(0xd10083ff)
	// str x0, [sp, #8]
	emit(0xf90007e0)
	// str x4, [sp, #16]
	emit(0xf9000be4)
	// str x5, [sp, #24]
	emit(0xf9000fe5)
	// str x6, [sp, #32]          ; overwrites original argc slot right before argv[0]
	emit(0xf90013e6)
	// add x1, sp, #8             ; argv = [exec, "__shim", "started", runID, orig_argv...]
	emit(0x910023e1)
	// mov x8, #221               ; SYS_execve
	emit(0xd2801ba8)
	// svc #0
	emit(0xd4000001)
	// mov x0, #127
	emit(0xd2800fe0)
	// mov x8, #93                ; SYS_exit
	emit(0xd2800ba8)
	// svc #0
	emit(0xd4000001)
	return b.Bytes()
}
