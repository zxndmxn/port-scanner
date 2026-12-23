package scanner

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// listen starts a loopback listener that hands every connection to handle.
func listen(t *testing.T, host string, handle func(net.Conn)) netip.AddrPort {
	t.Helper()
	l, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		t.Fatalf("listen on %s: %v", host, err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				handle(c)
			}()
		}
	}()
	return netip.MustParseAddrPort(l.Addr().String())
}

func send(s string) func(net.Conn) {
	return func(c net.Conn) { c.Write([]byte(s)) }
}

// hold keeps a connection open without sending, until the scanner closes it.
func hold(c net.Conn) { c.Read(make([]byte, 1)) }

// closedPort returns a loopback port that had a listener and no longer does.
func closedPort(t *testing.T, host string) netip.AddrPort {
	t.Helper()
	l, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
	return netip.MustParseAddrPort(l.Addr().String())
}

// silentPort returns a port that never answers a new connection: a listener
// with no backlog that is already full, so the kernel drops further SYNs.
func silentPort(t *testing.T) netip.AddrPort {
	t.Helper()
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { syscall.Close(fd) })
	if err := syscall.Bind(fd, &syscall.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Listen(fd, 0); err != nil {
		t.Fatal(err)
	}
	sa, err := syscall.Getsockname(fd)
	if err != nil {
		t.Fatal(err)
	}
	addr := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(sa.(*syscall.SockaddrInet4).Port))
	c, err := net.DialTimeout("tcp", addr.String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return addr
}

var testOptions = Options{Workers: 4, Rate: 1000, Timeout: 300 * time.Millisecond, BannerTimeout: 200 * time.Millisecond}

func scanOne(t *testing.T, a netip.AddrPort, o Options) (State, string) {
	t.Helper()
	r := Scan(context.Background(), []netip.Addr{a.Addr()}, []uint16{a.Port()}, o)
	return r.State(0, 0), r.Banners[a]
}

func TestStates(t *testing.T) {
	for _, tc := range []struct {
		name string
		addr netip.AddrPort
		want State
	}{
		{"open", listen(t, "127.0.0.1", send("hi\r\n")), Open},
		{"closed", closedPort(t, "127.0.0.1"), Closed},
		{"filtered", silentPort(t), Filtered},
	} {
		if got, _ := scanOne(t, tc.addr, testOptions); got != tc.want {
			t.Errorf("%s: state %d, want %d", tc.name, got, tc.want)
		}
	}
}

func TestIPv6(t *testing.T) {
	l, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skipf("no ::1 on this machine: %v", err)
	}
	l.Close()
	open := listen(t, "::1", send("six\n"))
	if got, banner := scanOne(t, open, testOptions); got != Open || banner != "six" {
		t.Errorf("open: state %d banner %q", got, banner)
	}
	if got, _ := scanOne(t, closedPort(t, "::1"), testOptions); got != Closed {
		t.Errorf("closed: state %d", got)
	}
}

func TestBanners(t *testing.T) {
	slow := func(delay time.Duration) func(net.Conn) {
		return func(c net.Conn) {
			time.Sleep(delay)
			c.Write([]byte("late\n"))
		}
	}
	for _, tc := range []struct {
		name   string
		handle func(net.Conn)
		want   string
	}{
		{"plain", send("SSH-2.0-test\r\n"), "SSH-2.0-test"},
		{"silent", hold, ""},
		{"slow within timeout", slow(20 * time.Millisecond), "late"},
		{"slow past timeout", slow(600 * time.Millisecond), ""},
		{"split in two writes", func(c net.Conn) {
			c.Write([]byte("220 "))
			time.Sleep(20 * time.Millisecond)
			c.Write([]byte("ready\n"))
		}, "220 ready"},
		{"never ends a line", func(c net.Conn) { c.Write([]byte("prompt> ")); hold(c) }, "prompt>"},
		{"huge", send(strings.Repeat("A", 1<<20)), strings.Repeat("A", BannerLimit)},
		{"escape codes", send("\x1b[31mred\x1b]0;title\x07\x00 \u202egnp\u009b2J\n"), "[31mred]0;title gnp2J"},
		{"binary", send("\xff\xfe ok"), "? ok"},
	} {
		if state, got := scanOne(t, listen(t, "127.0.0.1", tc.handle), testOptions); state != Open || got != tc.want {
			t.Errorf("%s: state %d banner %q, want open %q", tc.name, state, got, tc.want)
		}
	}
}

func TestNothingIsSent(t *testing.T) {
	got := make(chan int, 1)
	a := listen(t, "127.0.0.1", func(c net.Conn) {
		n, _ := c.Read(make([]byte, 64))
		got <- n
	})
	scanOne(t, a, testOptions)
	if n := <-got; n != 0 {
		t.Errorf("scanner wrote %d bytes", n)
	}
}

func TestInterrupt(t *testing.T) {
	open := listen(t, "127.0.0.1", hold)
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	d := &net.Dialer{}
	o := Options{Workers: 4, Rate: 100, Timeout: 30 * time.Second, BannerTimeout: 30 * time.Second,
		Dial: func(ctx context.Context, address string) (net.Conn, error) {
			if address == open.String() {
				return d.DialContext(ctx, "tcp", address)
			}
			<-ctx.Done() // a port that never answers
			return nil, ctx.Err()
		}}
	ports := []uint16{open.Port()}
	for p := range 1000 {
		ports = append(ports, uint16(p+1))
	}
	start := time.Now()
	r := Scan(ctx, []netip.Addr{open.Addr()}, ports, o)
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("took %s to stop", d)
	}
	rep := NewReport("x", r)
	if rep.Complete || rep.Done != 1 || len(rep.Hosts[0].Open) != 1 || rep.Hosts[0].Filtered != 0 {
		t.Errorf("partial report wrong: %+v", rep)
	}
	var out bytes.Buffer
	rep.WriteText(&out, false, 80)
	if !strings.Contains(out.String(), "interrupted: 1 of 1001 probes done") {
		t.Errorf("output:\n%s", out.String())
	}
}

func TestRateLimit(t *testing.T) {
	o := testOptions
	o.Rate = 100
	o.Dial = func(context.Context, string) (net.Conn, error) { return nil, syscall.ECONNREFUSED }
	ports := make([]uint16, 30)
	start := time.Now()
	Scan(context.Background(), []netip.Addr{netip.MustParseAddr("127.0.0.1")}, ports, o)
	if d := time.Since(start); d < 250*time.Millisecond {
		t.Errorf("30 probes at 100/s took only %s", d)
	}
}

// The limiter must also reach a high rate, not only stay under it.
func TestHighRateIsReached(t *testing.T) {
	o := testOptions
	o.Rate = 5000
	o.Dial = func(context.Context, string) (net.Conn, error) { return nil, syscall.ECONNREFUSED }
	start := time.Now()
	Scan(context.Background(), []netip.Addr{netip.MustParseAddr("127.0.0.1")}, make([]uint16, 5000), o)
	if d := time.Since(start); d < 900*time.Millisecond || d > 2*time.Second {
		t.Errorf("5000 probes at 5000/s took %s", d)
	}
}

func TestLocalErrorIsNotFiltered(t *testing.T) {
	o := testOptions
	o.Dial = func(context.Context, string) (net.Conn, error) { return nil, syscall.EMFILE }
	r := Scan(context.Background(), []netip.Addr{netip.MustParseAddr("127.0.0.1")}, []uint16{1}, o)
	rep := NewReport("x", r)
	if r.State(0, 0) != Failed || rep.Errors != 1 || rep.Complete || rep.Error == "" {
		t.Errorf("got %+v", rep)
	}
}

type selfConn struct{ net.Conn }

func (selfConn) LocalAddr() net.Addr  { return &net.TCPAddr{Port: 5} }
func (selfConn) RemoteAddr() net.Addr { return &net.TCPAddr{Port: 5} }
func (selfConn) Close() error         { return nil }

func TestSelfConnectIsClosed(t *testing.T) {
	o := testOptions
	o.Dial = func(context.Context, string) (net.Conn, error) { return selfConn{}, nil }
	if s, _ := scanOne(t, netip.MustParseAddrPort("127.0.0.1:5"), o); s != Closed {
		t.Errorf("state %d", s)
	}
}

func TestPorts(t *testing.T) {
	got, err := ParsePorts("80, 22,8000-8002,22")
	if err != nil || !slices.Equal(got, []uint16{22, 80, 8000, 8001, 8002}) {
		t.Errorf("got %v %v", got, err)
	}
	if s := Ranges(got); s != "22,80,8000-8002" {
		t.Errorf("Ranges = %q", s)
	}
	if all, _ := ParsePorts("1-65535"); len(all) != 65535 || Ranges(all) != "1-65535" {
		t.Error("full range")
	}
	for _, bad := range []string{"", "0", "65536", "a", "9-1", "1-", "-5", "1,,2"} {
		if _, err := ParsePorts(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if len(topPorts) != MaxTop || len(serviceNames) != MaxTop {
		t.Fatalf("list sizes %d %d", len(topPorts), len(serviceNames))
	}
	all, _ := TopPorts(MaxTop)
	if len(slices.Compact(all)) != MaxTop {
		t.Error("duplicate in the list")
	}
	for _, p := range all {
		if serviceNames[p] == "" {
			t.Errorf("no name for %d", p)
		}
	}
	for _, n := range []int{0, MaxTop + 1} {
		if _, err := TopPorts(n); err == nil {
			t.Errorf("--top %d accepted", n)
		}
	}
}

// Parsing only: nothing here opens a connection.
func TestTargets(t *testing.T) {
	ctx := context.Background()
	for target, n := range map[string]int{"127.0.0.1": 1, "::1": 1, "127.0.0.1/32": 1, "127.0.0.9/24": 256, "::1/120": 256} {
		got, _, err := Resolve(ctx, target)
		if err != nil || len(got) != n {
			t.Errorf("%s: %d addresses, %v", target, len(got), err)
		}
	}
	for _, target := range []string{"127.0.0.0/23", "127.0.0.0/8", "0.0.0.0/0", "::/64", "127.0.0.1/33", "x/24", ""} {
		if _, _, err := Resolve(ctx, target); err == nil {
			t.Errorf("%q accepted", target)
		}
	}
}

func TestManyHosts(t *testing.T) {
	o := testOptions
	o.Dial = func(context.Context, string) (net.Conn, error) { return nil, syscall.ECONNREFUSED }
	hosts, _ := expand("127.0.0.0/30")
	rep := NewReport("127.0.0.0/30", Scan(context.Background(), hosts, []uint16{1, 2}, o))
	var out bytes.Buffer
	rep.WriteText(&out, false, 80)
	want := "4 hosts with no open port not listed\n4 hosts: 0 open, 8 closed, 0 filtered\n"
	if out.String() != want {
		t.Errorf("got %q", out.String())
	}
}
