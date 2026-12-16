// Command bomscan-compare rebuilds public Dockerfiles with bomscan-engine and
// compares each build inventory with the engine's fetch inventory of the image
// that the project published from the same revision.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Visorian/bomscan/engine/internal/recipe"
)

type fixture struct {
	Name                string            `json:"name"`
	Repository          string            `json:"repository"`
	Tag                 string            `json:"tag"`
	Revision            string            `json:"revision"`
	Dockerfile          string            `json:"dockerfile"`
	Target              string            `json:"target,omitempty"`
	Platform            string            `json:"platform"`
	BuildArgs           map[string]string `json:"buildArgs,omitempty"`
	BaseOverrides       map[string]string `json:"baseOverrides,omitempty"`
	Image               string            `json:"image"`
	ProvenanceMaterials []string          `json:"provenanceMaterials"`
}

type measurement struct {
	ExitCode           int                `json:"exitCode"`
	WallSeconds        float64            `json:"wallSeconds"`
	MaxProcessRSSBytes int64              `json:"maxProcessRSSBytes"`
	CgroupPeakBytes    *int64             `json:"cgroupPeakBytes"`
	PhaseSeconds       map[string]float64 `json:"phaseSeconds,omitempty"`
}

type run struct {
	measurement
	Subject    string `json:"subject"`
	SBOMSHA256 string `json:"sbomSHA256"`
	Components int    `json:"components"`
}

type summary struct {
	SchemaVersion string                    `json:"schemaVersion"`
	GeneratedAt   string                    `json:"generatedAt"`
	Fixture       fixture                   `json:"fixture"`
	Input         map[string]string         `json:"input"`
	Provenance    map[string]any            `json:"provenance"`
	Tools         map[string]string         `json:"tools"`
	Build         run                       `json:"build"`
	Fetch         run                       `json:"fetch"`
	Totals        counts                    `json:"totals"`
	Ecosystems    map[string]*ecosystemDiff `json:"ecosystems"`
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "__measure" {
		os.Exit(measure(os.Args[2:]))
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := compareFixtures(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "bomscan-compare:", err)
		os.Exit(1)
	}
}

func compareFixtures(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("bomscan-compare", flag.ContinueOnError)
	fixtures := flags.String("fixtures", "../validation/public/fixtures.json", "fixture list")
	only := flags.String("only", "", "compare only the named fixture")
	engine := flags.String("engine", "bin/bomscan-engine", "bomscan-engine executable")
	syft := flags.String("syft", "../.tools/syft", "pinned Syft executable")
	output := flags.String("output", "../validation/public", "summary directory")
	cgroup := flags.Bool("cgroup", true, "measure each engine run in its own systemd user scope")
	keep := flags.Bool("keep", false, "keep the scratch directory")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %v", flags.Args())
	}
	data, err := os.ReadFile(*fixtures)
	if err != nil {
		return err
	}
	var list struct {
		Fixtures []fixture `json:"fixtures"`
	}
	if err := json.Unmarshal(data, &list); err != nil {
		return fmt.Errorf("%s: %w", *fixtures, err)
	}
	tools := make(map[string]string)
	for name, path := range map[string]*string{"engine": engine, "syft": syft} {
		if *path, err = filepath.Abs(*path); err != nil {
			return err
		}
		if tools[name+"SHA256"], err = fileSHA256(*path); err != nil {
			return err
		}
	}
	tools["comparerGo"] = runtime.Version()
	if release, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		tools["kernel"] = strings.TrimSpace(string(release))
	}
	matched := false
	for _, f := range list.Fixtures {
		if *only != "" && f.Name != *only {
			continue
		}
		matched = true
		result, err := compareFixture(ctx, f, *engine, *syft, *cgroup, *keep)
		if err != nil {
			return fmt.Errorf("%s: %w", f.Name, err)
		}
		result.Tools = tools
		data, err := json.MarshalIndent(result, "", "  ")
		if err != nil {
			return err
		}
		path := filepath.Join(*output, f.Name+".json")
		if err := os.WriteFile(path, append(data, '\n'), 0644); err != nil {
			return err
		}
		t := result.Totals
		fmt.Printf("%s: build %d, fetch %d, shared %d, missing %d, extra %d, version-mismatched %d; build %.1fs, fetch %.1fs -> %s\n",
			f.Name, t.BuildPackages, t.FetchPackages, t.Shared, t.Missing, t.Extra, t.VersionMismatched, result.Build.WallSeconds, result.Fetch.WallSeconds, path)
	}
	if !matched {
		return fmt.Errorf("no fixture named %q", *only)
	}
	return nil
}

func compareFixture(ctx context.Context, f fixture, engine, syft string, cgroup, keep bool) (*summary, error) {
	provenance, err := verifyProvenance(ctx, f)
	if err != nil {
		return nil, fmt.Errorf("verify published image: %w", err)
	}
	work, err := os.MkdirTemp("", "bomscan-compare-"+f.Name+".")
	if err != nil {
		return nil, err
	}
	if keep {
		fmt.Fprintln(os.Stderr, "scratch:", work)
	} else {
		defer removeMapped(work)
	}
	source := filepath.Join(work, "source")
	if err := checkout(ctx, f, source); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(source)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	dockerfile, err := recipe.ReadDockerfile(root, f.Dockerfile)
	if err != nil {
		return nil, err
	}
	original := fmt.Sprintf("%x", sha256.Sum256(dockerfile))
	if len(f.BaseOverrides) > 0 {
		dockerfile, err = overrideBases(dockerfile, f.BaseOverrides)
		if err != nil {
			return nil, err
		}
		if err := root.WriteFile(f.Dockerfile, dockerfile, 0644); err != nil {
			return nil, err
		}
	}
	validated := fmt.Sprintf("%x", sha256.Sum256(dockerfile))
	result := &summary{
		SchemaVersion: "bomscan.public-comparison/v1",
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
		Fixture:       f,
		Input:         map[string]string{"originalDockerfileSHA256": original, "validatedDockerfileSHA256": validated},
		Provenance:    provenance,
	}
	buildArgs := []string{"build", "--syft", syft, "--cache", filepath.Join(work, "build-cache"), "--output", filepath.Join(work, "build"),
		"--platform", f.Platform, "--file", f.Dockerfile}
	if f.Target != "" {
		buildArgs = append(buildArgs, "--target", f.Target)
	}
	keys := make([]string, 0, len(f.BuildArgs))
	for key := range f.BuildArgs {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		buildArgs = append(buildArgs, "--build-arg", key+"="+f.BuildArgs[key])
	}
	buildArgs = append(buildArgs, source)
	fetchArgs := []string{"fetch", "--syft", syft, "--cache", filepath.Join(work, "fetch-cache"), "--output", filepath.Join(work, "fetch"),
		"--platform", f.Platform, "--image", f.Image}
	var builtInventory, fetchedInventory inventory
	for _, step := range []struct {
		name      string
		arguments []string
		target    *run
		inventory *inventory
		subject   string
	}{
		{"build", buildArgs, &result.Build, &builtInventory, "filesystemDigest"},
		{"fetch", fetchArgs, &result.Fetch, &fetchedInventory, "imageDigest"},
	} {
		fmt.Fprintf(os.Stderr, "%s: engine %s\n", f.Name, step.name)
		m, err := measured(ctx, work, step.name, engine, step.arguments, cgroup)
		if err != nil {
			return nil, err
		}
		step.target.measurement = m
		receipt, err := os.ReadFile(filepath.Join(work, step.name, "receipt.json"))
		if err != nil {
			return nil, err
		}
		var fields map[string]any
		if err := json.Unmarshal(receipt, &fields); err != nil {
			return nil, err
		}
		step.target.Subject, _ = fields[step.subject].(string)
		step.target.PhaseSeconds = resolvePhaseSeconds(fields, filepath.Join(work, step.name+".log"))
		sbom, err := os.ReadFile(filepath.Join(work, step.name, "sbom.cdx.json"))
		if err != nil {
			return nil, err
		}
		digest := sha256.Sum256(sbom)
		step.target.SBOMSHA256 = hex.EncodeToString(digest[:])
		var document struct {
			Components []json.RawMessage `json:"components"`
		}
		if err := json.Unmarshal(sbom, &document); err != nil {
			return nil, err
		}
		step.target.Components = len(document.Components)
		if *step.inventory, err = parseInventory(sbom); err != nil {
			return nil, err
		}
	}
	result.Ecosystems, result.Totals = compare(builtInventory, fetchedInventory)
	return result, nil
}

func checkout(ctx context.Context, f fixture, directory string) error {
	if err := os.Mkdir(directory, 0755); err != nil {
		return err
	}
	for _, arguments := range [][]string{
		{"init", "--quiet"},
		// Fetch the release tag like a tag-triggered CI checkout, so VCS stamping
		// (for example Go's module version) sees the same ref.
		{"fetch", "--quiet", "--depth", "1", f.Repository, "+refs/tags/" + f.Tag + ":refs/tags/" + f.Tag},
		{"-c", "advice.detachedHead=false", "checkout", "--quiet", "--detach", "refs/tags/" + f.Tag},
	} {
		command := exec.CommandContext(ctx, "git", arguments...)
		command.Dir = directory
		if output, err := command.CombinedOutput(); err != nil {
			return fmt.Errorf("git %s: %w\n%s", arguments[0], err, output)
		}
	}
	command := exec.CommandContext(ctx, "git", "rev-parse", "HEAD")
	command.Dir = directory
	head, err := command.Output()
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(head)) != f.Revision {
		return fmt.Errorf("checked out %s, expected %s", head, f.Revision)
	}
	return nil
}

// overrideBases replaces FROM image references in a disposable checkout, so the
// build resolves the base digests recorded in the published image's provenance.
func overrideBases(data []byte, overrides map[string]string) ([]byte, error) {
	used := make(map[string]bool)
	var result bytes.Buffer
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := scanner.Text()
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.EqualFold(fields[0], "FROM") {
			for i, field := range fields[1:] {
				if replacement, ok := overrides[field]; ok && !strings.HasPrefix(field, "--") {
					fields[i+1] = replacement
					used[field] = true
					line = strings.Join(fields, " ")
					break
				}
			}
		}
		result.WriteString(line)
		result.WriteByte('\n')
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	for reference := range overrides {
		if !used[reference] {
			return nil, fmt.Errorf("base override %q matches no FROM instruction", reference)
		}
	}
	return result.Bytes(), nil
}

// measured runs the engine through the __measure helper, optionally in a new
// systemd user scope so the scope's memory.peak covers the engine, its
// namespaced RUN commands and Syft.
func measured(ctx context.Context, work, name, engine string, arguments []string, cgroup bool) (measurement, error) {
	self, err := os.Executable()
	if err != nil {
		return measurement{}, err
	}
	resultPath := filepath.Join(work, name+".measurement.json")
	logPath := filepath.Join(work, name+".log")
	command := []string{self, "__measure", resultPath, logPath, engine}
	command = append(command, arguments...)
	if cgroup {
		command = append([]string{"systemd-run", "--user", "--scope", "--quiet", "--collect", "-p", "MemoryAccounting=yes", "--"}, command...)
	}
	child := exec.CommandContext(ctx, command[0], command[1:]...)
	child.Stdout, child.Stderr = os.Stderr, os.Stderr
	runErr := child.Run()
	data, err := os.ReadFile(resultPath)
	if err != nil {
		return measurement{}, errors.Join(runErr, err, logTail(logPath))
	}
	var m measurement
	if err := json.Unmarshal(data, &m); err != nil {
		return measurement{}, err
	}
	if m.ExitCode != 0 || runErr != nil {
		return m, errors.Join(fmt.Errorf("engine %s exited with %d", name, m.ExitCode), runErr, logTail(logPath))
	}
	return m, nil
}

func canonicalPhase(name string) string {
	switch strings.ToLower(name) {
	case "evidence", "provenance", "bundle", "fingerprint", "catalog":
		return strings.ToLower(name)
	default:
		return strings.ToUpper(name)
	}
}

func resolvePhaseSeconds(fields map[string]any, logPath string) map[string]float64 {
	if phases := receiptPhaseSeconds(fields); phases != nil {
		return phases
	}
	return parsePhaseSecondsLog(logPath)
}

func receiptPhaseSeconds(fields map[string]any) map[string]float64 {
	buildField, ok := fields["build"].(map[string]any)
	if !ok {
		return nil
	}
	raw, ok := buildField["phaseSeconds"].(map[string]any)
	if !ok || len(raw) == 0 {
		return nil
	}
	phases := make(map[string]float64, len(raw))
	for name, value := range raw {
		if seconds, ok := value.(float64); ok && !math.IsNaN(seconds) && !math.IsInf(seconds, 0) && seconds >= 0 {
			phases[canonicalPhase(name)] += seconds
		}
	}
	if len(phases) == 0 {
		return nil
	}
	return phases
}

// parsePhaseSecondsLog falls back to engine timing lines when comparing an older
// -engine binary whose receipt predates structured build.phaseSeconds.
func parsePhaseSecondsLog(path string) map[string]float64 {
	file, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer file.Close()
	reader := bufio.NewReader(file)
	phases := make(map[string]float64)
	for {
		line, err := reader.ReadString('\n')
		trimmed := strings.TrimRight(line, "\r\n")
		if rest, ok := strings.CutPrefix(trimmed, "  timing "); ok {
			parts := strings.Fields(rest)
			if len(parts) == 2 {
				if seconds, parseErr := strconv.ParseFloat(parts[1], 64); parseErr == nil && !math.IsNaN(seconds) && !math.IsInf(seconds, 0) && seconds >= 0 {
					phases[canonicalPhase(parts[0])] += seconds
				}
			}
		}
		if err != nil {
			break
		}
	}
	if len(phases) == 0 {
		return nil
	}
	return phases
}

func logTail(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if len(data) > 4000 {
		data = data[len(data)-4000:]
	}
	return fmt.Errorf("engine log tail:\n%s", data)
}

func measure(args []string) int {
	if len(args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: __measure RESULT LOG COMMAND...")
		return 2
	}
	resultPath, logPath, command := args[0], args[1], args[2:]
	logFile, err := os.Create(logPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer logFile.Close()
	child := exec.Command(command[0], command[1:]...)
	child.Stdout, child.Stderr = io.Discard, logFile
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	start := time.Now()
	if err := child.Start(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	go func() {
		for s := range signals {
			_ = child.Process.Signal(s)
		}
	}()
	waitErr := child.Wait()
	m := measurement{WallSeconds: time.Since(start).Seconds(), ExitCode: child.ProcessState.ExitCode()}
	var exitErr *exec.ExitError
	if waitErr != nil && !errors.As(waitErr, &exitErr) {
		fmt.Fprintln(os.Stderr, waitErr)
		return 1
	}
	if usage, ok := child.ProcessState.SysUsage().(*syscall.Rusage); ok {
		m.MaxProcessRSSBytes = usage.Maxrss * 1024
	}
	if peak, err := cgroupPeak(); err == nil {
		m.CgroupPeakBytes = &peak
	}
	data, err := json.Marshal(m)
	if err == nil {
		err = os.WriteFile(resultPath, data, 0644)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

// cgroupPeak reads memory.peak of this process's cgroup when it is a transient
// systemd-run scope, which contains only this helper and the measured command.
func cgroupPeak() (int64, error) {
	data, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return 0, err
	}
	path, ok := strings.CutPrefix(strings.TrimSpace(string(data)), "0::")
	if !ok || !strings.HasPrefix(filepath.Base(path), "run-") || !strings.HasSuffix(path, ".scope") {
		return 0, fmt.Errorf("not in a transient scope")
	}
	value, err := os.ReadFile(filepath.Join("/sys/fs/cgroup", path, "memory.peak"))
	if err != nil {
		return 0, err
	}
	var peak int64
	_, err = fmt.Sscan(string(value), &peak)
	return peak, err
}

// removeMapped deletes scratch data that contains files owned by subordinate
// IDs, using the same ID mapping as the engine's builder.
func removeMapped(directory string) {
	arguments := []string{"--map-root-user"}
	for _, mapping := range []struct{ file, flag string }{{"/etc/subuid", "--map-users"}, {"/etc/subgid", "--map-groups"}} {
		start, count, err := subordinate(mapping.file)
		if err != nil {
			fmt.Fprintln(os.Stderr, "keep scratch:", directory, err)
			return
		}
		arguments = append(arguments, fmt.Sprintf("%s=1:%s:%s", mapping.flag, start, count))
	}
	arguments = append(arguments, "--", "rm", "-rf", "--", directory)
	if output, err := exec.Command("unshare", arguments...).CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "remove scratch %s: %v\n%s", directory, err, output)
	}
}

func subordinate(file string) (string, string, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return "", "", err
	}
	current, err := user.Current()
	if err != nil {
		return "", "", err
	}
	for line := range strings.Lines(string(data)) {
		parts := strings.Split(strings.TrimSpace(line), ":")
		if len(parts) == 3 && (parts[0] == current.Username || parts[0] == current.Uid) {
			return parts[1], parts[2], nil
		}
	}
	return "", "", fmt.Errorf("no subordinate IDs in %s", file)
}

func fileSHA256(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}
