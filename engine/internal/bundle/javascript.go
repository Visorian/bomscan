package bundle

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"path"
	"strings"
)

var moduleMarker = []byte(nodeModulesSuffix)

// scanJavaScriptFile pre-filters JavaScript files for an installed package's
// path across chunk boundaries with bounded memory before running the lexer.
func scanJavaScriptFile(ctx context.Context, input io.ReadSeeker, buf []byte, found func(string, int)) error {
	if len(buf) < len(moduleMarker)*2 {
		buf = make([]byte, 64<<10)
	}
	overlap := len(moduleMarker) - 1
	carry := 0
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, err := input.Read(buf[carry:])
		if n > 0 {
			window := buf[:carry+n]
			if bytes.Contains(window, moduleMarker) {
				if _, seekErr := input.Seek(0, io.SeekStart); seekErr != nil {
					return seekErr
				}
				return scanJavaScript(ctx, input, found)
			}
			nextCarry := min(len(window), overlap)
			copy(buf, window[len(window)-nextCarry:])
			carry = nextCarry
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

type lexicalFrame struct {
	quote  byte
	braces int
}

// boundary accepts a comment that consists of a module's path.
func boundary(source string) bool {
	if strings.ContainsAny(source, " \t\r") {
		return false
	}
	if _, ok := locator(source); ok {
		return true
	}
	_, ok := packageOf(source)
	return ok && path.Ext(source) != ""
}

// Bun, esbuild and Rolldown mark each module with a line comment in code, never
// with text inside strings or templates.
func scanJavaScript(ctx context.Context, input io.Reader, found func(string, int)) error {
	reader := bufio.NewReaderSize(&contextReader{ctx: ctx, reader: input}, 64<<10)
	return scanJavaScriptReader(reader, found)
}

func scanJavaScriptReader(reader *bufio.Reader, found func(string, int)) error {
	frames := []lexicalFrame{{}}
	line, column := 1, 0
	pending := ""
	pendingLine := 0
	expression := true
	control := false
	parentheses := []bool{}
	// Script token and comment scratch is bounded and reused for the entire file.
	var word [32]byte
	var comment []byte
	read := func() (byte, error) {
		c, err := reader.ReadByte()
		if err == nil {
			if c == '\n' {
				line++
				column = 0
			} else {
				column++
			}
		}
		return c, err
	}
	for {
		c, err := read()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		frame := &frames[len(frames)-1]
		if frame.quote != 0 {
			if frame.quote != '`' && (c == '\n' || c == '\r') {
				frames = frames[:len(frames)-1]
				expression = false
				continue
			}
			if c == '\\' {
				if _, err := read(); err != nil && !errors.Is(err, io.EOF) {
					return err
				}
				continue
			}
			if c == frame.quote {
				frames = frames[:len(frames)-1]
				expression = false
				continue
			}
			if frame.quote == '`' && c == '$' {
				if next, _ := reader.Peek(1); len(next) > 0 && next[0] == '{' {
					_, _ = read()
					frames = append(frames, lexicalFrame{braces: 1})
					expression = true
				}
			}
			continue
		}
		if pending != "" && !strings.ContainsRune(" \t\r\n\v\f", rune(c)) {
			next, _ := reader.Peek(1)
			comment := c == '/' && len(next) > 0 && (next[0] == '/' || next[0] == '*')
			if !comment {
				found(pending, pendingLine)
				pending = ""
			}
		}
		switch c {
		case '\'', '"', '`':
			frames = append(frames, lexicalFrame{quote: c})
		case '/':
			next, _ := reader.Peek(1)
			if len(next) == 0 {
				continue
			}
			if next[0] == '/' {
				commentLine, atStart := line, column == 1
				_, _ = read()
				comment = comment[:0]
				for {
					ch, err := read()
					if errors.Is(err, io.EOF) {
						break
					}
					if err != nil {
						return err
					}
					if ch == '\n' {
						break
					}
					if atStart && len(comment) < 8192 {
						comment = append(comment, ch)
					}
				}
				if atStart && bytes.Contains(comment, moduleMarker) {
					source := strings.TrimSpace(strings.TrimPrefix(string(comment), "#region "))
					if boundary(source) {
						pending, pendingLine = source, commentLine
					}
				} else if atStart && bytes.HasPrefix(comment, []byte("#endregion")) {
					pending = ""
				}
			} else if next[0] == '*' {
				_, _ = read()
				var previous byte
				for {
					ch, err := read()
					if errors.Is(err, io.EOF) {
						return nil
					}
					if err != nil {
						return err
					}
					if previous == '*' && ch == '/' {
						break
					}
					previous = ch
				}
			} else if expression {
				class, escaped := false, false
				for {
					ch, err := read()
					if errors.Is(err, io.EOF) {
						return nil
					}
					if err != nil {
						return err
					}
					if escaped {
						escaped = false
						continue
					}
					if ch == '\\' {
						escaped = true
						continue
					}
					if ch == '[' {
						class = true
					}
					if ch == ']' {
						class = false
					}
					if ch == '/' && !class {
						break
					}
					if ch == '\n' {
						break
					}
				}
				expression = false
			} else {
				expression = true
			}
		case '(':
			parentheses = append(parentheses, control)
			control, expression = false, true
		case ')':
			expression = false
			if len(parentheses) > 0 {
				expression = parentheses[len(parentheses)-1]
				parentheses = parentheses[:len(parentheses)-1]
			}
		case '{':
			expression = true
			if frame.braces > 0 {
				frame.braces++
			}
		case '}':
			expression = false
			if frame.braces > 0 {
				frame.braces--
				if frame.braces == 0 {
					frames = frames[:len(frames)-1]
				}
			}
		default:
			code := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '$'
			if code {
				word[0] = c
				n := 1
				for {
					next, _ := reader.Peek(1)
					if len(next) == 0 {
						break
					}
					ch := next[0]
					if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '_' || ch == '$') {
						break
					}
					_, _ = read()
					if n < len(word) {
						word[n] = ch
						n++
					}
				}
				switch string(word[:n]) {
				case "return", "throw", "case", "delete", "void", "typeof", "new", "yield", "await", "in", "instanceof":
					expression = true
				case "if", "for", "while", "with", "switch", "catch":
					control, expression = true, true
				default:
					expression = false
				}
			} else if strings.ContainsRune("[=,:;!?~+-*%&|^<>", rune(c)) {
				expression = true
			} else if c == ']' {
				expression = false
			}
		}
	}
}
