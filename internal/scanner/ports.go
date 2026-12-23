package scanner

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// MaxTop is the size of the built-in port list.
const MaxTop = 100

// TopPorts returns the first n ports of the built-in list, sorted.
func TopPorts(n int) ([]uint16, error) {
	if n < 1 || n > MaxTop {
		return nil, fmt.Errorf("--top must be 1 to %d", MaxTop)
	}
	out := slices.Clone(topPorts[:n])
	slices.Sort(out)
	return out, nil
}

// ParsePorts reads "22,80,8000-8100". The result is sorted without duplicates.
func ParsePorts(spec string) ([]uint16, error) {
	var seen [65536]bool
	for _, part := range strings.Split(spec, ",") {
		lo, hi, isRange := strings.Cut(strings.TrimSpace(part), "-")
		a, err := parsePort(lo)
		b := a
		if isRange && err == nil {
			b, err = parsePort(hi)
		}
		if err != nil {
			if isRange {
				return nil, fmt.Errorf(`invalid port range "%s" (want two ports 1 to 65535, no spaces)`, Clean(part, 40))
			}
			return nil, err
		}
		if b < a {
			return nil, fmt.Errorf("port range %d-%d runs backwards", a, b)
		}
		for p := a; p <= b; p++ {
			seen[p] = true
		}
	}
	var out []uint16
	for p, ok := range seen {
		if ok {
			out = append(out, uint16(p))
		}
	}
	return out, nil
}

func parsePort(s string) (int, error) {
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("invalid port %q (want 1 to 65535)", Clean(s, 20))
	}
	return n, nil
}

// Ranges writes sorted ports compactly, for example "1-3,80".
func Ranges(ports []uint16) string {
	var b strings.Builder
	for i := 0; i < len(ports); {
		j := i
		for j+1 < len(ports) && int(ports[j+1]) == int(ports[j])+1 {
			j++
		}
		if b.Len() > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, "%d", ports[i])
		if j > i {
			fmt.Fprintf(&b, "-%d", ports[j])
		}
		i = j + 1
	}
	return b.String()
}
