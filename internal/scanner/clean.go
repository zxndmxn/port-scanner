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
		case !unicode.IsPrint(r) || blank(r):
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

// blank reports characters that count as printable but show nothing: Braille
// blank, Hangul fillers, variation selectors and the like.
func blank(r rune) bool {
	return r == '\u2800' || r == '\U0001d159' ||
		unicode.In(r, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector)
}

// wide is a rough list of the characters a terminal draws two columns wide.
var wide = [][2]rune{
	{0x1100, 0x115f}, {0x2e80, 0xa4cf}, {0xac00, 0xd7a3}, {0xf900, 0xfaff},
	{0xfe30, 0xfe4f}, {0xff00, 0xff60}, {0xffe0, 0xffe6}, {0x1f300, 0x1faff},
	{0x20000, 0x3fffd},
}

func columns(r rune) int {
	for _, w := range wide {
		if r >= w[0] && r <= w[1] {
			return 2
		}
	}
	return 1
}

// fit cuts s to at most width terminal columns, ending in "…" when cut.
func fit(s string, width int) string {
	used := 0
	for _, r := range s {
		used += columns(r)
	}
	if used <= width {
		return s
	}
	used = 0
	for i, r := range s {
		if used+columns(r) > width-1 {
			return s[:i] + "…"
		}
		used += columns(r)
	}
	return s
}
