package scanner

import (
	"fmt"
	"io"
	"net/netip"
)

// listLimit: closed or filtered ports get their own rows only up to this many.
const listLimit = 20

const (
	reset = "\x1b[0m"
	lime  = "\x1b[38;5;118m" // lime green, the accent
	bold  = "\x1b[1;38;5;118m"
	amber = "\x1b[38;5;214m"
	dim   = "\x1b[38;5;245m"
)

// Report is the scan in the shape that is printed and encoded.
type Report struct {
	Target   string `json:"target"`
	Ports    string `json:"ports"`
	Complete bool   `json:"complete"`
	Probes   int    `json:"probes"`
	Done     int    `json:"probes_done"`
	Errors   int    `json:"errors"`
	Error    string `json:"first_error,omitempty"`
	Hosts    []Host `json:"hosts"`
}

// Host is the findings for one address.
type Host struct {
	Address       string     `json:"address"`
	Open          []OpenPort `json:"open"`
	Closed        int        `json:"closed"`
	Filtered      int        `json:"filtered"`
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
		Target:   Clean(target, 260),
		Ports:    Ranges(r.Ports),
		Complete: r.Done == r.Total() && r.Errors == 0,
		Probes:   r.Total(),
		Done:     r.Done,
		Errors:   r.Errors,
		Error:    r.Error,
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
func (rep *Report) WriteText(w io.Writer, color bool) {
	paint := func(code, s string) string {
		if !color {
			return s
		}
		return code + s + reset
	}
	row := func(port uint16, state, code, service, banner string) {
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

	open, closed, filtered, quiet := 0, 0, 0, 0
	for _, h := range rep.Hosts {
		open, closed, filtered = open+len(h.Open), closed+h.Closed, filtered+h.Filtered
		if len(rep.Hosts) > 1 && len(h.Open) == 0 {
			quiet++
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
		fmt.Fprintf(w, "  %d open, %d closed, %d filtered\n\n", len(h.Open), h.Closed, h.Filtered)
	}
	if len(rep.Hosts) > 1 {
		if quiet > 0 {
			fmt.Fprintf(w, "%d hosts with no open port not listed\n", quiet)
		}
		fmt.Fprintf(w, "%d hosts: %d open, %d closed, %d filtered\n", len(rep.Hosts), open, closed, filtered)
	}
	if rep.Done < rep.Probes {
		fmt.Fprintln(w, paint(amber, fmt.Sprintf("interrupted: %d of %d probes done, results are partial", rep.Done, rep.Probes)))
	}
	if rep.Errors > 0 {
		fmt.Fprintln(w, paint(amber, fmt.Sprintf("%d probes failed on this machine: %s", rep.Errors, rep.Error)))
	}
}
