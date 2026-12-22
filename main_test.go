package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/zxndmxn/port-scanner/internal/scanner"
)

// TestMain lets the test binary act as the tool, for the signal test.
func TestMain(m *testing.M) {
	if os.Getenv("PORT_SCANNER_RUN") == "1" {
		main()
	}
	os.Exit(m.Run())
}

func open(t *testing.T, banner string) string {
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
			c.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	return port
}

func runArgs(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(context.Background(), args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		{}, {"127.0.0.1", "::1"}, {"127.0.0.1", "-p", "1"}, {"-p", "1", "--top", "2", "127.0.0.1"},
		{"-p", "0", "127.0.0.1"}, {"--top", "101", "127.0.0.1"}, {"--workers", "0", "127.0.0.1"},
		{"--rate", "0", "127.0.0.1"}, {"--rate", "9999", "127.0.0.1"}, {"--timeout", "-1s", "127.0.0.1"},
		{"--banner-timeout", "1h", "127.0.0.1"}, {"--nope", "127.0.0.1"}, {"127.0.0.0/16"},
	} {
		if code, out, errs := runArgs(args...); code != 2 || out != "" || errs == "" {
			t.Errorf("%v: code %d out %q err %q", args, code, out, errs)
		}
	}
	if _, _, errs := runArgs("127.0.0.0/16"); !strings.Contains(errs, "too large") {
		t.Errorf("message: %q", errs)
	}
	if _, _, errs := runArgs("-p", "\x1b[31m", "127.0.0.1"); strings.Contains(errs, "\x1b") {
		t.Errorf("escape in error: %q", errs)
	}
	if code, _, _ := runArgs("--help"); code != 0 {
		t.Error("--help")
	}
}

func TestTextAndJSON(t *testing.T) {
	port := open(t, "hello\x1b[2J\r\n")
	code, out, errs := runArgs("-p", port, "127.0.0.1")
	if code != 0 || errs != "" || !strings.Contains(out, "open") || !strings.Contains(out, "hello[2J") || strings.Contains(out, "\x1b") {
		t.Errorf("code %d err %q out %q", code, errs, out)
	}
	code, out, _ = runArgs("--json", "-p", port, "127.0.0.1")
	var rep scanner.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	if code != 0 || !rep.Complete || len(rep.Hosts) != 1 || len(rep.Hosts[0].Open) != 1 || rep.Hosts[0].Open[0].Banner != "hello[2J" {
		t.Errorf("code %d report %+v", code, rep)
	}
}

func TestColor(t *testing.T) {
	port := open(t, "x\n")
	defer func(f func(io.Writer) bool) { isTTY = f }(isTTY)
	tty := false
	isTTY = func(io.Writer) bool { return tty }
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "xterm")
	colored := func(extra ...string) bool {
		_, out, _ := runArgs(append(extra, "-p", port, "127.0.0.1")...)
		return strings.Contains(out, "\x1b")
	}
	if colored() {
		t.Error("colour when piped")
	}
	tty = true
	if !colored() {
		t.Error("no colour on a terminal")
	}
	if colored("--no-color") || colored("--json") {
		t.Error("colour with --no-color or --json")
	}
	_, a, _ := runArgs("-p", port, "127.0.0.1")
	_, b, _ := runArgs("--no-color", "-p", port, "127.0.0.1")
	if regexp.MustCompile("\x1b\\[[0-9;]*m").ReplaceAllString(a, "") != b {
		t.Errorf("layout differs:\n%q\n%q", a, b)
	}
	t.Setenv("NO_COLOR", "1")
	if colored() {
		t.Error("colour with NO_COLOR")
	}
}

// Ctrl+C on the real program: it stops, prints what it has and exits 2.
func TestSIGINT(t *testing.T) {
	// One probe a second keeps the scan running until the signal arrives.
	cmd := exec.Command(os.Args[0], "--rate", "1", "-p", "1-100", "127.0.0.1")
	cmd.Env = append(os.Environ(), "PORT_SCANNER_RUN=1")
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1500 * time.Millisecond)
	cmd.Process.Signal(syscall.SIGINT)
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		cmd.Process.Kill()
		t.Fatal("did not stop")
	}
	if code := cmd.ProcessState.ExitCode(); code != 2 || !strings.Contains(out.String(), "results are partial") {
		t.Errorf("code %d out:\n%s", code, out.String())
	}
}
