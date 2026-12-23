// Package scanner is a TCP connect scanner.
package scanner

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"
)

// State is what one connection attempt showed.
type State uint8

const (
	Unscanned State = iota // not tried, or cut off by an interrupt
	Open                   // the connection was accepted
	Closed                 // the connection was refused
	Filtered               // no answer in time, or a host or firewall said unreachable
	Failed                 // this machine could not make the attempt
)

// burstWindow is how far behind schedule the rate limiter may catch up.
const burstWindow = 10 * time.Millisecond

// BannerLimit is the most that is ever read from an open port.
const BannerLimit = 256

// Options controls a scan. Zero values are not usable; set every field.
type Options struct {
	Workers       int
	Rate          int // new connections per second, across all hosts
	Timeout       time.Duration
	BannerTimeout time.Duration
	// HasRoute reports whether this machine has a route to an address. Nil
	// asks the kernel.
	HasRoute func(netip.AddrPort) bool
	// Dial replaces the network in tests.
	Dial func(ctx context.Context, address string) (net.Conn, error)
}

// Result holds one state for every host and port.
type Result struct {
	Hosts   []netip.Addr
	Ports   []uint16
	states  []State // host index * len(Ports) + port index
	Banners map[netip.AddrPort]string
	Done    int
	Errors  int
	Error   string // the first local error
	// Interrupted: the context ended before all probes and banners were done.
	Interrupted bool
}

// State returns the state of port index p on host index h.
func (r *Result) State(h, p int) State { return r.states[h*len(r.Ports)+p] }

// Total is the number of probes asked for.
func (r *Result) Total() int { return len(r.states) }

// Scan probes every port on every host. When ctx is cancelled it stops and
// returns what it has.
func Scan(ctx context.Context, hosts []netip.Addr, ports []uint16, o Options) *Result {
	r := &Result{
		Hosts:   hosts,
		Ports:   ports,
		states:  make([]State, len(hosts)*len(ports)),
		Banners: map[netip.AddrPort]string{},
	}
	if o.Dial == nil {
		d := &net.Dialer{}
		o.Dial = func(ctx context.Context, address string) (net.Conn, error) {
			return d.DialContext(ctx, "tcp", address)
		}
	}

	if o.HasRoute == nil {
		o.HasRoute = hasRoute
	}

	var mu sync.Mutex
	var wg sync.WaitGroup
	jobs := make(chan int)
	for range min(o.Workers, len(r.states)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				addr := netip.AddrPortFrom(hosts[i/len(ports)], ports[i%len(ports)])
				state, banner, err := probe(ctx, addr, o)
				if state == Unscanned {
					continue
				}
				// An open port whose banner wait was cut off.
				cut := state == Open && ctx.Err() != nil
				mu.Lock()
				r.Interrupted = r.Interrupted || cut
				r.states[i] = state
				r.Done++
				if banner != "" {
					r.Banners[addr] = banner
				}
				if err != nil {
					r.Errors++
					if r.Error == "" {
						r.Error = Clean(err.Error(), 200)
					}
				}
				mu.Unlock()
			}
		}()
	}

	// Ports are the outer loop, so one host is not hit with all its ports in a row.
	interval := time.Second / time.Duration(o.Rate)
	next := time.Now()
	timer := time.NewTimer(0)
	defer timer.Stop()
dispatch:
	for p := range ports {
		for h := range hosts {
			timer.Reset(time.Until(next))
			select {
			case <-ctx.Done():
				break dispatch
			case <-timer.C:
			}
			// Timers wake late by up to a millisecond or so. Make that up, but
			// never more than burstWindow worth of connections at once.
			if floor := time.Now().Add(-max(interval, burstWindow)); next.Before(floor) {
				next = floor
			}
			next = next.Add(interval)
			select {
			case <-ctx.Done():
				break dispatch
			case jobs <- h*len(ports) + p:
			}
		}
	}
	close(jobs)
	wg.Wait()
	if ctx.Err() != nil && r.Done < r.Total() {
		r.Interrupted = true
	}
	return r
}

func probe(ctx context.Context, addr netip.AddrPort, o Options) (State, string, error) {
	if ctx.Err() != nil {
		return Unscanned, "", nil
	}
	dctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	conn, err := o.Dial(dctx, addr.String())
	if err != nil {
		if ctx.Err() != nil {
			return Unscanned, "", nil
		}
		s := classify(err)
		// These come back both from a firewall's ICMP reply and from this
		// machine having no way there. The routing table tells them apart.
		if s == Failed && unreachable(err) && o.HasRoute(addr) {
			s = Filtered
		}
		if s != Failed {
			err = nil
		}
		return s, "", err
	}
	defer conn.Close()
	// Dialling a free local port from that same port connects to itself
	// (TCP simultaneous open). Nothing is listening there.
	if l, rem := conn.LocalAddr(), conn.RemoteAddr(); l != nil && rem != nil && l.String() == rem.String() {
		return Closed, "", nil
	}
	return Open, readBanner(ctx, conn, o.BannerTimeout), nil
}

func classify(err error) State {
	var ne net.Error
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return Closed
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout(),
		errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM):
		return Filtered
	}
	return Failed
}

// unreachable matches the errors Linux gives for ICMP net unreachable or
// prohibited, protocol unreachable, and unknown or isolated hosts.
func unreachable(err error) bool {
	for _, e := range []syscall.Errno{syscall.ENETUNREACH, syscall.ENOPROTOOPT, syscall.ENONET, syscall.EHOSTDOWN} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

// hasRoute looks the address up in the routing table. Connecting a UDP socket
// does that and sends nothing.
func hasRoute(addr netip.AddrPort) bool {
	c, err := net.Dial("udp", addr.String())
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// readBanner reads what the service sends on its own, up to the first newline.
// Nothing is ever written to the connection.
func readBanner(ctx context.Context, conn net.Conn, timeout time.Duration) string {
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return ""
	}
	buf := make([]byte, BannerLimit)
	n := 0
	for n < len(buf) {
		m, err := conn.Read(buf[n:])
		n += m
		if err != nil || bytes.IndexByte(buf[:n], '\n') >= 0 {
			break
		}
	}
	return Clean(string(buf[:n]), BannerLimit)
}
