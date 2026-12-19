package recipe

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/moby/buildkit/frontend/dockerfile/instructions"
	"github.com/moby/buildkit/frontend/dockerfile/shell"
)

// GoDriver requests a second inspection of a checked-in Go build driver.
// The browser must check the conditional input before choosing the source path.
type GoDriver struct {
	Source       string `json:"source"`
	Prebuilt     string `json:"prebuilt"`
	flag, target string
	runtime      *SourceRuntime
}

var conditionalBuild = regexp.MustCompile(`^if +\[ +! +-f +([\w.-]+) +\] *; *then +go +run +([\w./-]+\.go) +(?:-([\w-]+) +)?build +([\w.-]+) *; *mv +([\w.-]+) +([\w.-]+) *; *fi$`)
var archReference = regexp.MustCompile(`\$(?:TARGETARCH\b|\{TARGETARCH\})`)

func expandArch(text string, env scriptValues) string {
	if env["TARGETARCH"] != "amd64" {
		return text
	}
	return archReference.ReplaceAllLiteralString(text, "amd64")
}

func (rt *SourceRuntime) conditionalDriver(lex *shell.Lex, globals []instructions.ArgCommand, stage instructions.Stage, source string) *GoDriver {
	i := len(stage.Commands) - 1
	if i < 0 || stage.Platform != "" {
		return nil
	}
	run, ok := stage.Commands[i].(*instructions.RunCommand)
	if !ok || !run.PrependShell || len(run.CmdLine) != 1 || len(run.FlagsUsed) != 0 || len(run.Files) != 0 || !strings.HasPrefix(run.CmdLine[0], "if ") {
		return nil
	}
	before := stage.Commands[:i]
	dir, context, _ := buildInputs(before)
	if !context || dir == "" || dir == "/" {
		return nil
	}
	for _, cmd := range before {
		switch c := cmd.(type) {
		case *instructions.ArgCommand, *instructions.WorkdirCommand:
		case *instructions.EnvCommand:
			for _, pair := range c.Env {
				if pair.Key != "CGO_ENABLED" {
					return nil
				}
			}
		case *instructions.CopyCommand:
			if !singleCopy(c) || c.From != "" || (c.SourcePaths[0] != "." && c.SourcePaths[0] != "./") {
				return nil
			}
		default:
			return nil
		}
	}
	env := scriptEnv(lex, globals, before, scriptValues{"TARGETARCH": "amd64"})
	if env["CGO_ENABLED"] != "0" {
		return nil
	}
	for key := range env {
		if strings.HasPrefix(key, "GO") {
			return nil
		}
	}
	m := conditionalBuild.FindStringSubmatch(expandArch(run.CmdLine[0], env))
	if m == nil || !plainName.MatchString(m[1]) || m[1] != m[6] || dir+m[1] != source || m[4] != m[5] || m[4] != path.Base(rt.Binary) || !plainName.MatchString(m[4]) {
		return nil
	}
	driver := strings.TrimPrefix(m[2], "./")
	if !fs.ValidPath(driver) || !sourcePath.MatchString(driver) {
		return nil
	}
	rt.BuilderCommand, rt.WorkDir, rt.Context, rt.ImplicitOutput = i, path.Clean(dir), true, true
	return &GoDriver{Source: driver, Prebuilt: m[1], flag: m[3], target: m[4], runtime: rt}
}

// Go drops semantic major suffixes from the default command name.
var majorSuffix = regexp.MustCompile(`/v(?:[2-9]|[1-9][0-9]+)$`)

// Read the module directive before asking Go to resolve the actual packages.
func modulePath(text string) string {
	for line := range strings.SplitSeq(text, "\n") {
		line, _, _ = strings.Cut(line, "//")
		parts := strings.Fields(line)
		if len(parts) != 2 || parts[0] != "module" {
			continue
		}
		name := parts[1]
		if name[0] == '"' || name[0] == '`' {
			var err error
			name, err = strconv.Unquote(name)
			if err != nil {
				return ""
			}
		}
		if sourcePath.MatchString(name) && fs.ValidPath(name) {
			return name
		}
		return ""
	}
	return ""
}

// InspectSourceFiles resolves implicit Go outputs and conditional build
// drivers using only files present in the filtered Docker build context.
func InspectSourceFiles(input io.Reader, version string, files map[string]string) (*SourceHints, error) {
	h, err := InspectSourceWithVersion(input, version)
	if err != nil || (h.GoDriver == nil && h.moduleRuntime == nil) {
		return h, err
	}
	mod := modulePath(files["go.mod"])
	if mod == "" {
		return h, nil
	}
	if h.moduleRuntime != nil {
		if path.Base(majorSuffix.ReplaceAllString(mod, "")) == h.ModuleOutput {
			h.GoEntry, h.Runtime = ".", h.moduleRuntime
		}
		return h, nil
	}
	d := h.GoDriver
	if _, exists := files[d.Prebuilt]; exists {
		return h, nil
	}
	text := files[d.Source]
	if len(text) == 0 || len(text) > 512<<10 {
		return h, nil
	}
	file, err := parser.ParseFile(token.NewFileSet(), d.Source, text, parser.SkipObjectResolution)
	if err != nil || file.Name.Name != "main" {
		return h, nil
	}
	entry, field := driverPackage(file, d.target, mod)
	if entry == "" {
		return h, nil
	}
	parameters := buildParameters(file, field)
	if parameters == nil {
		return h, nil
	}
	args := []string{"build"}
	if d.flag != "" {
		tag := driverTag(file, parameters, d.flag)
		if tag == "" {
			return h, nil
		}
		args = append(args, "-tags", tag)
	}
	d.runtime.BuildArgs = append(args, "-o", d.target, entry)
	h.GoEntry, h.Runtime = entry, d.runtime
	return h, nil
}

func literalString(expr ast.Expr) string {
	if lit, ok := expr.(*ast.BasicLit); ok && lit.Kind == token.STRING {
		s, _ := strconv.Unquote(lit.Value)
		return s
	}
	return ""
}

func singleString(expr ast.Expr) string {
	lit, ok := expr.(*ast.CompositeLit)
	if !ok || len(lit.Elts) != 1 {
		return ""
	}
	array, ok := lit.Type.(*ast.ArrayType)
	if !ok || array.Len != nil || !isIdent(array.Elt, "string") {
		return ""
	}
	return literalString(lit.Elts[0])
}

// Require exactly one target in a map keyed by strings. Its declared output
// and its single in-module package must both agree with the shell's mv.
func driverPackage(file *ast.File, target, module string) (string, string) {
	var entry, field string
	for node := range ast.Preorder(file) {
		lit, ok := node.(*ast.CompositeLit)
		if !ok {
			continue
		}
		m, ok := lit.Type.(*ast.MapType)
		if !ok || !isIdent(m.Key, "string") {
			continue
		}
		for _, elem := range lit.Elts {
			kv, ok := elem.(*ast.KeyValueExpr)
			if !ok || literalString(kv.Key) != target {
				continue
			}
			value, ok := kv.Value.(*ast.CompositeLit)
			if !ok || entry != "" {
				return "", ""
			}
			var output bool
			for _, member := range value.Elts {
				pair, ok := member.(*ast.KeyValueExpr)
				if !ok {
					return "", ""
				}
				key, ok := pair.Key.(*ast.Ident)
				if !ok {
					return "", ""
				}
				switch strings.ToLower(key.Name) {
				case "binary", "binaryname", "output":
					if literalString(pair.Value) != target || output {
						return "", ""
					}
					output = true
				case "tags":
					return "", ""
				}
				pkg, local := strings.CutPrefix(singleString(pair.Value), module+"/")
				if !local {
					continue
				}
				if entry != "" || path.Base(pkg) != target || !sourcePath.MatchString(pkg) || !fs.ValidPath(pkg) || strings.Contains(pkg, "...") {
					return "", ""
				}
				entry, field = "./"+pkg, key.Name
			}
			if !output || entry == "" {
				return "", ""
			}
		}
	}
	return entry, field
}

// Match argv := []string{"build"} followed by a call that receives
// argv, the build tags and the selected target's package list.
func buildParameters(file *ast.File, field string) *ast.FuncDecl {
	var forward string
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		var argv string
		for _, stmt := range fn.Body.List {
			a, ok := stmt.(*ast.AssignStmt)
			if !ok || len(a.Lhs) != 1 || len(a.Rhs) != 1 {
				continue
			}
			id, ok := a.Lhs[0].(*ast.Ident)
			if !ok {
				continue
			}
			if singleString(a.Rhs[0]) == "build" {
				argv = id.Name
				continue
			}
			if id.Name != argv {
				continue
			}
			call, ok := a.Rhs[0].(*ast.CallExpr)
			if !ok || !call.Ellipsis.IsValid() || len(call.Args) != 3 || !isIdent(call.Args[0], argv) {
				return nil
			}
			f, ok := call.Fun.(*ast.Ident)
			if !ok || forward != "" {
				return nil
			}
			sel, ok := call.Args[2].(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != field {
				return nil
			}
			forward = f.Name
		}
	}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != forward || fn.Body == nil || len(fn.Body.List) == 0 {
			continue
		}
		params := fn.Type.Params.List
		if len(params) != 3 || len(params[0].Names) != 1 || len(params[2].Names) != 1 {
			return nil
		}
		result, ok := fn.Body.List[len(fn.Body.List)-1].(*ast.ReturnStmt)
		if !ok || len(result.Results) != 1 {
			return nil
		}
		call, ok := result.Results[0].(*ast.CallExpr)
		if ok && call.Ellipsis.IsValid() && isIdent(call.Fun, "append") && len(call.Args) == 2 &&
			isIdent(call.Args[0], params[0].Names[0].Name) && isIdent(call.Args[1], params[2].Names[0].Name) {
			return fn
		}
	}
	return nil
}

// A CLI flag is not necessarily a Go build tag. Follow its bool binding to
// a literal tag assignment and require a matching -tags argument.
func driverTag(file *ast.File, parameters *ast.FuncDecl, flag string) string {
	var binding, tag, tags string
	for node := range ast.Preorder(file) {
		call, ok := node.(*ast.CallExpr)
		if !ok || len(call.Args) != 4 || literalString(call.Args[1]) != flag {
			continue
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || !isIdent(sel.X, "flag") || sel.Sel.Name != "BoolVar" {
			continue
		}
		ptr, ok := call.Args[0].(*ast.UnaryExpr)
		if !ok || ptr.Op != token.AND {
			return ""
		}
		id, ok := ptr.X.(*ast.Ident)
		if !ok || binding != "" {
			return ""
		}
		binding = id.Name
	}
	if binding == "" {
		return ""
	}
	for node := range ast.Preorder(file) {
		check, ok := node.(*ast.IfStmt)
		if !ok || !isIdent(check.Cond, binding) {
			continue
		}
		if len(check.Body.List) != 1 || check.Else != nil || tag != "" {
			return ""
		}
		a, ok := check.Body.List[0].(*ast.AssignStmt)
		if !ok || len(a.Lhs) != 1 || len(a.Rhs) != 1 {
			return ""
		}
		id, ok := a.Lhs[0].(*ast.Ident)
		if !ok {
			return ""
		}
		tags, tag = id.Name, singleString(a.Rhs[0])
	}
	if !goTags.MatchString(tag) {
		return ""
	}
	for node := range ast.Preorder(parameters.Body) {
		call, ok := node.(*ast.CallExpr)
		if !ok || len(call.Args) != 3 || !isIdent(call.Fun, "append") || literalString(call.Args[1]) != "-tags" {
			continue
		}
		join, ok := call.Args[2].(*ast.CallExpr)
		if !ok || len(join.Args) != 2 || !isIdent(join.Args[0], tags) {
			continue
		}
		if sel, ok := join.Fun.(*ast.SelectorExpr); ok && isIdent(sel.X, "strings") && sel.Sel.Name == "Join" {
			return tag
		}
	}
	return ""
}

func isIdent(e ast.Expr, expected string) bool {
	id, ok := e.(*ast.Ident)
	return ok && id.Name == expected
}
