package scanner

import (
	"fmt"
	"io"
	"net/netip"
)

// listLimit: closed or filtered ports get their own rows only up to this many.
const listLimit = 20

// bannerColumn is where the banner starts in a text row; minBanner is the
// least shown of it on a very narrow terminal.
const (
	bannerColumn = 38
	minBanner    = 8
)

const (
	reset = "\x1b[0m"
	lime  = "\x1b[38;5;118m" // lime green, the accent
	bold  = "\x1b[1;38;5;118m"
	amber = "\x1b[38;5;214m"
	dim   = "\x1b[38;5;245m"
)

// Report is the scan in the shape that is printed and encoded.
type Report struct {
	Target      string    `json:"target"`
	Ports       string    `json:"ports"`
	Complete    bool      `json:"complete"`
	Interrupted bool      `json:"interrupted"`
	Probes      int       `json:"probes"`
	Done        int       `json:"probes_done"`
	Errors      int       `json:"errors"`
	Error       string    `json:"first_error,omitempty"`
	Skipped     []Skipped `json:"skipped,omitempty"`
	Hosts       []Host    `json:"hosts"`
}

// Skipped is an address in the target that was left out on purpose.
type Skipped struct {
	Address string `json:"address"`
	Reason  string `json:"reason"`
}

// Host is the findings for one address.
type Host struct {
	Address       string     `json:"address"`
	Open          []OpenPort `json:"open"`
	Closed        int        `json:"closed"`
	Filtered      int        `json:"filtered"`
	NotScanned    int        `json:"not_scanned"` // interrupted or failed
	ClosedPorts   string     `json:"closed_ports,omitempty"`
	FilteredPorts string     `json:"filtered_ports,omitempty"`
	closed        []uint16
	filtered      []uint16
}

// OpenPort is a port that accepted a connection.
type OpenPort struct {
	Port    uint16 `json:"port"`
	Service string `json:"service,omitempty"`
	Banner  string `json:"banner,omitempty"`
}

// NewReport groups a result by host.
func NewReport(target string, r *Result) *Report {
	rep := &Report{
		Target:      Clean(target, 260),
		Ports:       Ranges(r.Ports),
		Complete:    !r.Interrupted && r.Done == r.Total() && r.Errors == 0,
		Interrupted: r.Interrupted,
		Probes:      r.Total(),
		Done:        r.Done,
		Errors:      r.Errors,
		Error:       r.Error,
		Hosts:       []Host{},
	}
	for h, addr := range r.Hosts {
		host := Host{Address: addr.String(), Open: []OpenPort{}}
		for p, port := range r.Ports {
			switch r.State(h, p) {
			case Open:
				host.Open = append(host.Open, OpenPort{port, serviceNames[port], r.Banners[netip.AddrPortFrom(addr, port)]})
			case Closed:
				host.closed = append(host.closed, port)
			case Filtered:
				host.filtered = append(host.filtered, port)
			default:
				host.NotScanned++
			}
		}
		host.Closed, host.Filtered = len(host.closed), len(host.filtered)
		host.ClosedPorts, host.FilteredPorts = Ranges(host.closed), Ranges(host.filtered)
		rep.Hosts = append(rep.Hosts, host)
	}
	return rep
}

// WriteText prints the report. color adds escapes only; the layout is the same
// without them. With several hosts, those with no open port are only counted.
// Rows are cut to width columns. The first write error is returned.
func (rep *Report) WriteText(out io.Writer, color bool, width int) error {
	w := &firstError{w: out}
	paint := func(code, s string) string {
		if !color {
			return s
		}
		return code + s + reset
	}
	row := func(port uint16, state, code, service, banner string) {
		banner = fit(banner, max(width-bannerColumn, minBanner))
		if service != "" || banner != "" {
			line := fmt.Sprintf("  %-10s %s", fmt.Sprintf("%d/tcp", port), paint(code, fmt.Sprintf("%-9s", state)))
			if banner != "" {
				service = fmt.Sprintf("%-14s %s", service, paint(dim, banner))
			}
			fmt.Fprintln(w, line+" "+service)
			return
		}
		fmt.Fprintf(w, "  %-10s %s\n", fmt.Sprintf("%d/tcp", port), paint(code, state))
	}

	for _, s := range rep.Skipped {
		fmt.Fprintf(w, "skipped %s (%s)\n", s.Address, s.Reason)
	}
	open, closed, filtered, missed := 0, 0, 0, 0
	quiet, partly, untouched := 0, 0, 0
	for _, h := range rep.Hosts {
		open, closed, filtered, missed = open+len(h.Open), closed+h.Closed, filtered+h.Filtered, missed+h.NotScanned
		if len(rep.Hosts) > 1 && len(h.Open) == 0 {
			switch {
			case h.NotScanned == 0:
				quiet++
			case h.Closed+h.Filtered == 0:
				untouched++
			default:
				partly++
			}
			continue
		}
		fmt.Fprintln(w, paint(bold, h.Address))
		rows := len(h.Open) > 0 || (h.Closed > 0 && h.Closed <= listLimit) || (h.Filtered > 0 && h.Filtered <= listLimit)
		if rows {
			fmt.Fprintln(w, paint(dim, "  PORT       STATE     SERVICE        BANNER"))
		}
		// One pass in port order over the three sorted lists.
		o, c, f := h.Open, h.closed, h.filtered
		if len(c) > listLimit {
			c = nil
		}
		if len(f) > listLimit {
			f = nil
		}
		for len(o)+len(c)+len(f) > 0 {
			op, cp, fp := 1<<16, 1<<16, 1<<16
			if len(o) > 0 {
				op = int(o[0].Port)
			}
			if len(c) > 0 {
				cp = int(c[0])
			}
			if len(f) > 0 {
				fp = int(f[0])
			}
			switch {
			case op < cp && op < fp:
				row(o[0].Port, "open", lime, o[0].Service, o[0].Banner)
				o = o[1:]
			case cp < fp:
				row(c[0], "closed", dim, serviceNames[c[0]], "")
				c = c[1:]
			default:
				row(f[0], "filtered", amber, serviceNames[f[0]], "")
				f = f[1:]
			}
		}
		fmt.Fprintf(w, "  %d open, %d closed, %d filtered%s\n\n", len(h.Open), h.Closed, h.Filtered, notScanned(h.NotScanned))
	}
	if len(rep.Hosts) > 1 {
		if quiet > 0 {
			fmt.Fprintf(w, "%s with no open port not listed\n", count(quiet, "host"))
		}
		if partly > 0 {
			fmt.Fprintf(w, "%s only partly scanned, no open port so far\n", count(partly, "host"))
		}
		if untouched > 0 {
			fmt.Fprintf(w, "%s not scanned\n", count(untouched, "host"))
		}
		fmt.Fprintf(w, "%s: %d open, %d closed, %d filtered", count(len(rep.Hosts), "host"), open, closed, filtered)
		if missed > 0 {
			fmt.Fprintf(w, ", %s not scanned", count(missed, "port"))
		}
		fmt.Fprintln(w)
	}
	if rep.Interrupted {
		fmt.Fprintln(w, paint(amber, fmt.Sprintf("interrupted: %d of %s done, results are partial", rep.Done, count(rep.Probes, "probe"))))
	}
	if rep.Errors > 0 {
		fmt.Fprintln(w, paint(amber, fmt.Sprintf("%s failed on this machine: %s", count(rep.Errors, "probe"), rep.Error)))
	}
	return w.err
}

// count writes "1 host" or "2 hosts".
func count(n int, noun string) string {
	if n != 1 {
		noun += "s"
	}
	return fmt.Sprintf("%d %s", n, noun)
}

func notScanned(n int) string {
	if n == 0 {
		return ""
	}
	return fmt.Sprintf(", %d not scanned", n)
}

type firstError struct {
	w   io.Writer
	err error
}

func (f *firstError) Write(p []byte) (int, error) {
	if f.err != nil {
		return 0, f.err
	}
	n, err := f.w.Write(p)
	f.err = err
	return n, err
}
