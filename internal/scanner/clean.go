package scanner

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// Clean makes untrusted text safe to print on one line. Control and formatting
// characters (ESC, C1 codes, bidi overrides) are removed, runs of white space
// become one space, invalid UTF-8 becomes "?", and at most max runes are kept.
func Clean(s string, max int) string {
	s = strings.ToValidUTF8(s, "?")
	var b strings.Builder
	n, space := 0, false
	for _, r := range s {
		switch {
		case r == ' ' || r == '\t' || r == '\r' || r == '\n':
			space = b.Len() > 0
			continue
		case r == utf8.RuneError:
			r = '?'
		case !unicode.IsPrint(r):
			continue
		}
		if space {
			if n++; n > max {
				break
			}
			b.WriteByte(' ')
			space = false
		}
		if n++; n > max {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}
