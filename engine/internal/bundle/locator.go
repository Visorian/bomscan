package bundle

import (
	"bytes"
	"crypto/sha256"
	"hash"
	"regexp"
	"strings"
)

const (
	bunLocatorPrefix  = "node_modules/.bun/"
	nodeModulesSuffix = "node_modules/"
	inlineNameLimit   = 256
)

var (
	bunLocatorPrefixBytes = []byte(bunLocatorPrefix)
	npmVersion            = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z][0-9A-Za-z.-]*)?(?:\+[0-9A-Za-z][0-9A-Za-z.-]*)?$`)
	npmName               = regexp.MustCompile(`^(?:@[a-z0-9._-]+/)?[a-z0-9._-]+$`)
)

func validIdentity(name, version string) bool {
	return npmName.MatchString(name) && npmVersion.MatchString(version)
}

func parseLocatorStore(store string) (identity, bool) {
	separator := strings.LastIndexByte(store, '@')
	if separator <= 0 {
		return identity{}, false
	}
	name, version := store[:separator], store[separator+1:]
	if strings.HasPrefix(name, "@") {
		name = strings.Replace(name, "+", "/", 1)
	}
	if base, suffix, ok := strings.Cut(version, "+"); ok && len(suffix) == 16 && hexadecimal(suffix) {
		version = base
	}
	if !validIdentity(name, version) {
		return identity{}, false
	}
	return identity{name: name, version: version}, true
}

func locator(source string) (identity, bool) {
	_, tail, ok := strings.Cut(source, bunLocatorPrefix)
	if !ok {
		return identity{}, false
	}
	store, rest, ok := strings.Cut(tail, "/"+nodeModulesSuffix)
	if !ok {
		return identity{}, false
	}
	pkg, ok := parseLocatorStore(store)
	if !ok || !strings.HasPrefix(rest, pkg.name+"/") || len(rest) == len(pkg.name)+1 {
		return identity{}, false
	}
	return pkg, true
}

func hexadecimal(value string) bool {
	for _, c := range value {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

type locatorState uint8

const (
	locSearchBun locatorState = iota
	locNameStart
	locNameScopeStart
	locNameScope
	locNamePkgStart
	locNamePkg
	locVerMajorStart
	locVerMajor
	locVerMinorStart
	locVerMinor
	locVerPatchStart
	locVerPatch
	locVerPreStart
	locVerPre
	locVerBuildStart
	locVerBuild
	locMatchNodeModules
	locMatchRestName
	locMatchRestSlash
	locMatchRestTrailing
	locMatched
	locRejected
)

// locatorMatcher determines in strict O(1) memory whether a streamed UTF-8
// source string satisfies locator(source), without buffering rejected
// candidates of any length. Callers materialize the full identity only once
// the source qualifies (inline for short sources, lazily via sourceOffset for
// long sources).
type locatorMatcher struct {
	state      locatorState
	tailBuf    [len(bunLocatorPrefix) - 1]byte
	tailLen    int
	nameInline [inlineNameLimit]byte
	nameLen    int
	nameHashed bool
	nameHash   hash.Hash
	restHash   hash.Hash
	nmMatched  int
	restPos    int
	one        [1]byte
}

func (m *locatorMatcher) reset() {
	m.state = locSearchBun
	m.tailLen = 0
	m.nameLen = 0
	m.nameHashed = false
	m.nameHash = nil
	m.restHash = nil
	m.nmMatched = 0
	m.restPos = 0
}

func (m *locatorMatcher) qualified() bool {
	return m.state == locMatched
}

func (m *locatorMatcher) recordNameByte(b byte) {
	if !m.nameHashed {
		if m.nameLen < len(m.nameInline) {
			m.nameInline[m.nameLen] = b
			m.nameLen++
			return
		}
		m.nameHash = sha256.New()
		_, _ = m.nameHash.Write(m.nameInline[:m.nameLen])
		m.nameHashed = true
	}
	m.one[0] = b
	_, _ = m.nameHash.Write(m.one[:])
	m.nameLen++
}

func isNameChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '.' || b == '_' || b == '-'
}

func isDigit(b byte) bool {
	return b >= '0' && b <= '9'
}

func isAlnum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func isVerIdentChar(b byte) bool {
	return isAlnum(b) || b == '.' || b == '-'
}

func (m *locatorMatcher) write(chunk []byte) {
	if len(chunk) == 0 || m.state == locMatched || m.state == locRejected {
		return
	}
	if m.state == locSearchBun {
		chunk = m.searchBun(chunk)
		if len(chunk) == 0 || m.state != locNameStart {
			return
		}
	}
	for i := 0; i < len(chunk); i++ {
		b := chunk[i]
		switch m.state {
		case locNameStart:
			if b == '@' {
				m.recordNameByte('@')
				m.state = locNameScopeStart
			} else if isNameChar(b) {
				m.recordNameByte(b)
				m.state = locNamePkg
			} else {
				m.state = locRejected
				return
			}
		case locNameScopeStart:
			if isNameChar(b) {
				m.recordNameByte(b)
				m.state = locNameScope
			} else {
				m.state = locRejected
				return
			}
		case locNameScope:
			if isNameChar(b) {
				m.recordNameByte(b)
			} else if b == '+' || b == '/' {
				m.recordNameByte('/')
				m.state = locNamePkgStart
			} else {
				m.state = locRejected
				return
			}
		case locNamePkgStart:
			if isNameChar(b) {
				m.recordNameByte(b)
				m.state = locNamePkg
			} else {
				m.state = locRejected
				return
			}
		case locNamePkg:
			if isNameChar(b) {
				m.recordNameByte(b)
			} else if b == '@' {
				m.state = locVerMajorStart
			} else {
				m.state = locRejected
				return
			}
		case locVerMajorStart:
			if isDigit(b) {
				m.state = locVerMajor
			} else {
				m.state = locRejected
				return
			}
		case locVerMajor:
			if isDigit(b) {
				continue
			} else if b == '.' {
				m.state = locVerMinorStart
			} else {
				m.state = locRejected
				return
			}
		case locVerMinorStart:
			if isDigit(b) {
				m.state = locVerMinor
			} else {
				m.state = locRejected
				return
			}
		case locVerMinor:
			if isDigit(b) {
				continue
			} else if b == '.' {
				m.state = locVerPatchStart
			} else {
				m.state = locRejected
				return
			}
		case locVerPatchStart:
			if isDigit(b) {
				m.state = locVerPatch
			} else {
				m.state = locRejected
				return
			}
		case locVerPatch:
			switch {
			case isDigit(b):
				continue
			case b == '-':
				m.state = locVerPreStart
			case b == '+':
				m.state = locVerBuildStart
			case b == '/':
				m.nmMatched = 0
				m.state = locMatchNodeModules
			default:
				m.state = locRejected
				return
			}
		case locVerPreStart:
			if isAlnum(b) {
				m.state = locVerPre
			} else {
				m.state = locRejected
				return
			}
		case locVerPre:
			switch {
			case isVerIdentChar(b):
				continue
			case b == '+':
				m.state = locVerBuildStart
			case b == '/':
				m.nmMatched = 0
				m.state = locMatchNodeModules
			default:
				m.state = locRejected
				return
			}
		case locVerBuildStart:
			if isAlnum(b) {
				m.state = locVerBuild
			} else {
				m.state = locRejected
				return
			}
		case locVerBuild:
			switch {
			case isVerIdentChar(b):
				continue
			case b == '/':
				m.nmMatched = 0
				m.state = locMatchNodeModules
			default:
				m.state = locRejected
				return
			}
		case locMatchNodeModules:
			if b != nodeModulesSuffix[m.nmMatched] {
				m.state = locRejected
				return
			}
			m.nmMatched++
			if m.nmMatched == len(nodeModulesSuffix) {
				m.restPos = 0
				if m.nameHashed {
					m.restHash = sha256.New()
				}
				m.state = locMatchRestName
			}
		case locMatchRestName:
			if !m.nameHashed {
				if b != m.nameInline[m.restPos] {
					m.state = locRejected
					return
				}
				m.restPos++
				if m.restPos == m.nameLen {
					m.state = locMatchRestSlash
				}
			} else {
				need := m.nameLen - m.restPos
				avail := len(chunk) - i
				take := min(need, avail)
				_, _ = m.restHash.Write(chunk[i : i+take])
				m.restPos += take
				i += take - 1
				if m.restPos == m.nameLen {
					var wantSum, gotSum [sha256.Size]byte
					m.nameHash.Sum(wantSum[:0])
					m.restHash.Sum(gotSum[:0])
					if wantSum != gotSum {
						m.state = locRejected
						return
					}
					m.state = locMatchRestSlash
				}
			}
		case locMatchRestSlash:
			if b != '/' {
				m.state = locRejected
				return
			}
			m.state = locMatchRestTrailing
		case locMatchRestTrailing:
			m.state = locMatched
			return
		default:
			return
		}
	}
}

func (m *locatorMatcher) searchBun(chunk []byte) []byte {
	const overlap = len(bunLocatorPrefix) - 1
	if m.tailLen > 0 {
		var boundary [2 * overlap]byte
		take := min(len(chunk), overlap)
		n := copy(boundary[:], m.tailBuf[:m.tailLen])
		n += copy(boundary[n:], chunk[:take])
		if idx := bytes.Index(boundary[:n], bunLocatorPrefixBytes); idx >= 0 {
			after := idx + len(bunLocatorPrefix) - m.tailLen
			m.state = locNameStart
			m.tailLen = 0
			return chunk[after:]
		}
	}
	if idx := bytes.Index(chunk, bunLocatorPrefixBytes); idx >= 0 {
		m.state = locNameStart
		m.tailLen = 0
		return chunk[idx+len(bunLocatorPrefix):]
	}
	if len(chunk) >= overlap {
		copy(m.tailBuf[:], chunk[len(chunk)-overlap:])
		m.tailLen = overlap
		return nil
	}
	keep := min(m.tailLen+len(chunk), overlap)
	drop := m.tailLen + len(chunk) - keep
	copy(m.tailBuf[:], m.tailBuf[drop:m.tailLen])
	copy(m.tailBuf[m.tailLen-drop:], chunk)
	m.tailLen = keep
	return nil
}
