//go:build linux

package shim

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/sys/unix"
)

// ELFReaders are the tools that get a shim of their own next to a stub. Most list
// the libraries of a program for a later copy. upx rejects a stub as too small.
var ELFReaders = []string{"ldd", "lddtree", "objdump", "patchelf", "readelf", "scanelf", "upx"}

var (
	// The dynamic loader lists libraries too.
	elfReader = regexp.MustCompile(`([/\w.-]*)\b(` + strings.Join(ELFReaders, "|") + `|ld-linux|ld-musl)\b`)
	// Each of these can start a tool with another PATH.
	otherPath = regexp.MustCompile(`\bPATH=|\benv\s+-|\bsudo\b|\bsu\b|sh\s+-\w*l|--login\b`)
	// With --path, --ldpath and --from, scanelf takes files from other places than its
	// arguments. The letters in the first brackets start the value of an option.
	scanelfSearch = regexp.MustCompile(`^(-[^-zskNFoEMO]*[plf]|--(pat|ld|fr))`)
)

// BypassesReaders reports whether a command names one of these tools in a way that can
// miss its shim: by a path or a longer name, after a change of PATH, or without a shim because the image
// did not have the tool when the command started.
func BypassesReaders(command string, shims []string) bool {
	for _, match := range elfReader.FindAllStringSubmatch(command, -1) {
		if match[1] != "" || !slices.Contains(shims, match[2]) || otherPath.MatchString(command) {
			return true
		}
	}
	return false
}

// readersBypassShim reports whether a command would find an ELF reader that is not
// the shim, because the same RUN installed it or changed PATH.
func readersBypassShim() bool {
	return slices.ContainsFunc(ELFReaders, func(name string) bool {
		found, err := exec.LookPath(name)
		return err == nil && filepath.Dir(found) != MountDir
	})
}

const (
	stubFile   = "stub-"
	usesFile   = "uses-"
	reportFile = "needs-"
)

// markStub tells the engine that the RUN is about to write a stub.
func markStub() error { return mark(stubFile) }

// markUses tells the engine that the RUN is about to look at its EnvCargoUses, so its result
// depends on them.
func markUses() error { return mark(usesFile) }

func mark(name string) error {
	if !inRun() {
		return nil
	}
	return note(name)
}

func inRun() bool {
	_, err := os.Stat(StateMountDir)
	return err == nil
}

func note(name string) error {
	file, err := os.CreateTemp(StateMountDir, name+"*")
	if err != nil {
		return err
	}
	return file.Close()
}

// ReadState reads what the shims of a RUN left in its StateMountDir: whether it wrote
// a stub, whether it looked at its EnvCargoUses, and the IDs of the RUNs whose programs a
// command needed. An ID is empty if the shim could not tell.
func ReadState(dir string) (stubbed, readUses bool, needs []string, err error) {
	entries, err := os.ReadDir(dir)
	for _, entry := range entries {
		if id, ok := strings.CutPrefix(entry.Name(), reportFile); ok {
			needs = append(needs, id[:max(0, strings.LastIndex(id, "-"))])
		}
		stubbed = stubbed || strings.HasPrefix(entry.Name(), stubFile)
		readUses = readUses || strings.HasPrefix(entry.Name(), usesFile)
	}
	return stubbed, readUses, needs, err
}

// needProgram reports that a command needs the program behind a stub. The engine then
// stops the RUN, even if a script ignores the error.
func needProgram(runID, command string) error {
	return errors.Join(fmt.Errorf("%s needs a program that is not compiled yet", command), note(reportFile+runID+"-"))
}

// stubStarted runs in place of a program that was not compiled.
func stubStarted(args []string) error {
	if len(args) < 2 {
		return errors.New("a stub passes its RUN and its arguments")
	}
	return needProgram(args[0], args[1])
}

func execELFReader(name string, args []string) error {
	real, err := findRealExecutable(name)
	if err != nil {
		return err
	}
	for _, arg := range args {
		if err := inspect(name, arg); err != nil {
			return err
		}
	}
	return unix.Exec(real, append([]string{real}, args...), os.Environ())
}

// inspect reports the stubs that an argument of an ELF reader names. Only scanelf
// searches directories.
func inspect(reader, arg string) error {
	unknown := reader == "scanelf" && scanelfSearch.MatchString(arg)
	if list, ok := strings.CutPrefix(arg, "@"); ok {
		_, err := os.Stat(list)
		unknown = err == nil
	}
	if unknown {
		// The files can be anything, so only the engine knows if one can be a stub.
		return note(reportFile + "-")
	}
	info, err := os.Stat(arg)
	if err != nil {
		return nil
	}
	if info.Mode().IsRegular() {
		if runID, ok := StubRun(arg); ok {
			return needProgram(runID, reader)
		}
	}
	if !info.IsDir() || reader != "scanelf" {
		return nil
	}
	return filepath.WalkDir(arg, func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return nil // The tool reports what it cannot read.
		}
		if entry.IsDir() && slices.Contains([]string{"/dev", "/proc", "/sys"}, name) {
			return filepath.SkipDir
		}
		if entry.Type().IsRegular() {
			if runID, ok := StubRun(name); ok {
				return needProgram(runID, reader)
			}
		}
		return nil
	})
}

// StubRun returns the ID of the RUN that wrote the stub with this name.
func StubRun(name string) (string, bool) {
	file, err := os.Open(name)
	if err != nil {
		return "", false
	}
	defer file.Close()
	head := make([]byte, stubPageSize)
	n, err := io.ReadFull(file, head)
	if n == 0 || err != nil && !errors.Is(err, io.ErrUnexpectedEOF) || !bytes.HasPrefix(head, []byte("\x7fELF")) {
		return "", false
	}
	_, rest, ok := bytes.Cut(head[:n], []byte(EngineMountPath+"\x00__shim\x00started\x00"))
	runID, _, _ := bytes.Cut(rest, []byte{0})
	return string(runID), ok
}
