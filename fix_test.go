package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// holdOpen accepts, sends banner and keeps the connection open.
func holdOpen(t *testing.T, banner string) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Write([]byte(banner))
			go func() { c.Read(make([]byte, 1)); c.Close() }()
		}
	}()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	return port
}

func decode(t *testing.T, s string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		t.Fatalf("not JSON: %v: %q", err, s)
	}
	return m
}

// The loopback network's broadcast address: Linux refuses to connect to it.
func TestBroadcastIsSkipped(t *testing.T) {
	code, out, _ := runArgs("--json", "-p", "80", "127.255.255.255/32")
	m := decode(t, out)
	if code != 0 || m["errors"] != 0.0 || m["complete"] != true || m["skipped"] == nil {
		t.Errorf("code %d: %s", code, out)
	}
	_, out, _ = runArgs("-p", "80", "127.255.255.255/32")
	if !strings.Contains(out, "skipped 127.255.255.255 (broadcast address)") {
		t.Errorf("text: %q", out)
	}
}

func TestInterruptWhileReadingBanner(t *testing.T) {
	port := holdOpen(t, "220 partial")
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(300*time.Millisecond, cancel)
	var out bytes.Buffer
	code := run(ctx, []string{"--json", "--banner-timeout", "30s", "-p", port, "127.0.0.1"}, &out, io.Discard)
	m := decode(t, out.String())
	if code != 2 || m["complete"] != false || m["interrupted"] != true || !strings.Contains(out.String(), "220 partial") {
		t.Errorf("code %d: %s", code, out.String())
	}
}

func TestZoneWithEscapeIsRejected(t *testing.T) {
	for _, args := range [][]string{{"-p", "1"}, {"--json", "-p", "1"}} {
		code, out, errs := runArgs(append(args, "::1%\x1b[31mRED")...)
		if code != 2 || out != "" || strings.Contains(errs, "\x1b") || !strings.Contains(errs, "zone") {
			t.Errorf("code %d out %q err %q", code, out, errs)
		}
	}
}

func TestBannerFitsWidth(t *testing.T) {
	port := open(t, "220 "+strings.Repeat("x", 200)+"\n")
	defer func(f func(io.Writer) int) { termWidth = f }(termWidth)
	t.Setenv("COLUMNS", "")
	for width, want := range map[int]int{0: 80, 60: 60, 120: 120} {
		termWidth = func(io.Writer) int { return width }
		_, out, _ := runArgs("-p", port, "127.0.0.1")
		longest := 0
		for _, l := range strings.Split(out, "\n") {
			longest = max(longest, utf8.RuneCountInString(l))
		}
		if longest != want {
			t.Errorf("terminal %d: longest line %d, want %d", width, longest, want)
		}
	}
	_, out, _ := runArgs("--json", "-p", port, "127.0.0.1")
	if !strings.Contains(out, strings.Repeat("x", 200)) {
		t.Error("--json must keep the whole banner")
	}
}

type fullDisk struct{}

func (fullDisk) Write([]byte) (int, error) { return 0, errors.New("no space left on device") }

func TestFullDisk(t *testing.T) {
	port := open(t, "x\n")
	for _, args := range [][]string{{"-p", port}, {"--json", "-p", port}} {
		var errs bytes.Buffer
		code := run(context.Background(), append(args, "127.0.0.1"), fullDisk{}, &errs)
		if code != 2 || !strings.Contains(errs.String(), "no space") {
			t.Errorf("%v: code %d err %q", args, code, errs.String())
		}
	}
}

func TestSpacedRangeIsNamed(t *testing.T) {
	_, _, errs := runArgs("-p", "22 - 30", "127.0.0.1")
	if !strings.Contains(errs, `"22 - 30"`) {
		t.Errorf("err %q", errs)
	}
}

func TestInterruptDuringLookup(t *testing.T) {
	old := resolve
	defer func() { resolve = old }()
	resolve = func(ctx context.Context, _ string) ([]netip.Addr, []netip.Addr, error) {
		<-ctx.Done()
		return nil, nil, ctx.Err()
	}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	var out bytes.Buffer
	code := run(ctx, []string{"--json", "-p", "1", "name.invalid"}, &out, io.Discard)
	m := decode(t, out.String())
	if hosts, ok := m["hosts"].([]any); !ok || len(hosts) != 0 || code != 2 || m["interrupted"] != true || m["complete"] != false {
		t.Errorf("code %d: %s", code, out.String())
	}
}
