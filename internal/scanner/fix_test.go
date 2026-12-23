package scanner

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestUnreachableWithRouteIsFiltered(t *testing.T) {
	for _, errno := range []syscall.Errno{syscall.ENETUNREACH, syscall.ENOPROTOOPT, syscall.ENONET, syscall.EHOSTDOWN} {
		for route, want := range map[bool]State{true: Filtered, false: Failed} {
			o := testOptions
			o.Dial = func(context.Context, string) (net.Conn, error) { return nil, errno }
			o.HasRoute = func(netip.AddrPort) bool { return route }
			if got, _ := scanOne(t, netip.MustParseAddrPort("127.0.0.1:1"), o); got != want {
				t.Errorf("%v, route %v: state %d, want %d", errno, route, got, want)
			}
		}
	}
}

// fakeScan runs against no network. It stops after n probes when n > 0.
func fakeScan(cidr string, ports []uint16, n int, open string) *Report {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	o := testOptions
	o.Workers = 1
	calls := 0
	o.Dial = func(_ context.Context, address string) (net.Conn, error) {
		if calls++; n > 0 && calls > n {
			cancel()
			return nil, context.Canceled
		}
		if address == open {
			return selfless{}, nil
		}
		return nil, syscall.ECONNREFUSED
	}
	hosts, _ := expand(cidr)
	return NewReport(cidr, Scan(ctx, hosts, ports, o))
}

// selfless is an open connection that never says anything.
type selfless struct{ net.Conn }

func (selfless) LocalAddr() net.Addr             { return nil }
func (selfless) RemoteAddr() net.Addr            { return nil }
func (selfless) Close() error                    { return nil }
func (selfless) SetReadDeadline(time.Time) error { return nil }
func (selfless) Read([]byte) (int, error)        { return 0, net.ErrClosed }

func text(rep *Report) string {
	var out bytes.Buffer
	rep.WriteText(&out, false, 80)
	return out.String()
}

func TestInterruptedRangeShowsUnscanned(t *testing.T) {
	out := text(fakeScan("127.0.0.0/28", []uint16{1, 2}, 20, ""))
	for _, want := range []string{
		"4 hosts with no open port not listed", // both ports tried
		"12 hosts only partly scanned",         // one port tried
		"12 ports not scanned",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	out = text(fakeScan("127.0.0.0/28", []uint16{1, 2}, 1, ""))
	if !strings.Contains(out, "15 hosts not scanned") || strings.Contains(out, "16 hosts with no open port") {
		t.Errorf("got:\n%s", out)
	}
}

func TestSingular(t *testing.T) {
	out := text(fakeScan("127.0.0.0/31", []uint16{1}, 0, "127.0.0.0:1"))
	if !strings.Contains(out, "1 host with no open port not listed") {
		t.Errorf("got:\n%s", out)
	}
	out = text(fakeScan("127.0.0.0/32", []uint16{1, 2}, 1, ""))
	if !strings.Contains(out, "1 of 2 probes done") || !strings.Contains(out, "0 filtered, 1 not scanned") {
		t.Errorf("got:\n%s", out)
	}
	o := testOptions
	o.Dial = func(context.Context, string) (net.Conn, error) { return nil, syscall.EMFILE }
	hosts, _ := expand("127.0.0.0/32")
	out = text(NewReport("x", Scan(context.Background(), hosts, []uint16{1}, o)))
	if !strings.Contains(out, "1 probe failed") {
		t.Errorf("got:\n%s", out)
	}
}

func TestSplitBroadcast(t *testing.T) {
	_, n24, _ := net.ParseCIDR("127.9.9.0/24")
	_, n31, _ := net.ParseCIDR("127.8.8.0/31")
	hosts, _ := expand("127.9.9.252/30")
	rest, b := SplitBroadcast(append(hosts, netip.MustParseAddr("127.8.8.1")), []net.Addr{n24, n31})
	if len(rest) != 4 || len(b) != 1 || b[0].String() != "127.9.9.255" {
		t.Errorf("rest %v broadcast %v", rest, b)
	}
}

func TestFit(t *testing.T) {
	for in, want := range map[string]string{"abcd": "abcd", "abcdef": "abc…", "漢漢漢": "漢…"} {
		if got := fit(in, 4); got != want {
			t.Errorf("fit(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestBlankCharactersDropped(t *testing.T) {
	in := "a\u2800\u3164\uffa0\u115f\u1160\u034f\ufe0f\U000e0100\U0001d159b"
	if got := Clean(in, 100); got != "ab" {
		t.Errorf("got %+q", got)
	}
}
