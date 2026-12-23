// port-scanner is a TCP connect scanner for one host or a small range.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/zxndmxn/port-scanner/internal/scanner"
)

var version = "dev"

// Upper bounds, so a typo cannot turn the scan into a flood.
const (
	maxWorkers = 1000
	maxRate    = 5000
	maxTimeout = 30 * time.Second
)

// resolve and termWidth are replaced in tests.
var (
	resolve   = scanner.Resolve
	termWidth = ttyWidth
)

// ttyWidth asks the terminal for its width. It is 0 when w is not a terminal.
func ttyWidth(w io.Writer) int {
	f, ok := w.(*os.File)
	if !ok {
		return 0
	}
	var size struct{ row, col, x, y uint16 }
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), syscall.TIOCGWINSZ, uintptr(unsafe.Pointer(&size))); errno != 0 {
		return 0
	}
	return int(size.col)
}

// textWidth is the terminal's width, else $COLUMNS, else 80.
func textWidth(w io.Writer) int {
	if n := termWidth(w); n > 0 {
		return n
	}
	if n, err := strconv.Atoi(os.Getenv("COLUMNS")); err == nil && n > 0 {
		return n
	}
	return 80
}

// buildVersion prefers the -ldflags value, then the module version that
// "go install ...@vX.Y.Z" and a tagged checkout record.
func buildVersion() string {
	if version == "dev" {
		if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
			return bi.Main.Version
		}
	}
	return version
}

// cleanWriter strips control characters from the flag package's messages,
// which quote arguments as given.
type cleanWriter struct{ w io.Writer }

func (c cleanWriter) Write(p []byte) (int, error) {
	lines := strings.Split(string(p), "\n")
	for i, l := range lines {
		text := strings.TrimLeft(l, " \t")
		indent := strings.ReplaceAll(l[:len(l)-len(text)], "\t", "    ")
		lines[i] = indent + scanner.Clean(text, 2048)
	}
	_, err := io.WriteString(c.w, strings.Join(lines, "\n"))
	return len(p), err
}

// isTTY reports whether w is a terminal. Tests replace it.
var isTTY = func(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// useColor: only on a terminal, never with --no-color, NO_COLOR (any non-empty value) or TERM=dumb.
func useColor(w io.Writer, noColorFlag bool) bool {
	return !noColorFlag && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb" && isTTY(w)
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	// After the first Ctrl+C, restore the default so a second one kills.
	context.AfterFunc(ctx, stop)
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

// Exit codes: 0 the scan finished, 2 usage error, failed probes or interrupted.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("port-scanner", flag.ContinueOnError)
	fs.SetOutput(cleanWriter{stderr})
	var (
		ports   = fs.String("p", "", "`ports` to scan, for example 22,80,8000-8100")
		top     = fs.Int("top", scanner.MaxTop, "scan the first `N` ports of the built-in list")
		workers = fs.Int("workers", 100, "connections in flight at once")
		rate    = fs.Int("rate", 500, "new connections per second")
		timeout = fs.Duration("timeout", time.Second, "connect timeout; no answer in this time is filtered")
		banner  = fs.Duration("banner-timeout", time.Second, "how long to wait for a banner on an open port")
		asJSON  = fs.Bool("json", false, "emit JSON")
		noColor = fs.Bool("no-color", false, "disable colour (also off when piped or NO_COLOR is set)")
		ver     = fs.Bool("version", false, "print version")
	)
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: port-scanner [flags] HOST|CIDR\n\nOnly scan systems you own or are authorized to test.\n\nflags:")
		fs.PrintDefaults()
	}
	fail := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "error: "+format+"\n", a...)
		return 2
	}
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if *ver {
		fmt.Fprintln(stdout, "port-scanner", buildVersion())
		return 0
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	for _, a := range fs.Args() {
		if len(a) > 1 && a[0] == '-' {
			return fail("flags go before the target: %q", a)
		}
	}
	switch {
	case fs.NArg() == 0:
		fs.Usage()
		return 2
	case fs.NArg() > 1:
		return fail("one target at a time")
	case set["p"] && set["top"]:
		return fail("-p and --top cannot be combined")
	case *workers < 1 || *workers > maxWorkers:
		return fail("--workers must be 1 to %d", maxWorkers)
	case *rate < 1 || *rate > maxRate:
		return fail("--rate must be 1 to %d", maxRate)
	case *timeout < time.Millisecond || *timeout > maxTimeout:
		return fail("--timeout must be 1ms to %s", maxTimeout)
	case *banner < time.Millisecond || *banner > maxTimeout:
		return fail("--banner-timeout must be 1ms to %s", maxTimeout)
	}

	var list []uint16
	var err error
	if set["p"] {
		list, err = scanner.ParsePorts(*ports)
	} else {
		list, err = scanner.TopPorts(*top)
	}
	if err != nil {
		return fail("%s", err)
	}
	target := fs.Arg(0)
	hosts, others, err := resolve(ctx, target)
	var rep *scanner.Report
	switch {
	case err != nil && ctx.Err() != nil:
		// Interrupted during the name lookup: still print a report.
		rep = &scanner.Report{Target: scanner.Clean(target, 260), Ports: scanner.Ranges(list), Interrupted: true, Hosts: []scanner.Host{}}
		fmt.Fprintln(stderr, "interrupted during the name lookup, nothing was scanned")
	case err != nil:
		return fail("%s", err)
	default:
		if len(others) > 0 {
			fmt.Fprintf(stderr, "note: %s also resolves to %v; scanning %s only\n", scanner.Clean(target, 100), others, hosts[0])
		}
		local, err := net.InterfaceAddrs()
		if err != nil {
			return fail("cannot read network interfaces: %s", err)
		}
		hosts, broadcast := scanner.SplitBroadcast(hosts, local)
		res := scanner.Scan(ctx, hosts, list, scanner.Options{
			Workers: *workers, Rate: *rate, Timeout: *timeout, BannerTimeout: *banner,
		})
		rep = scanner.NewReport(target, res)
		for _, a := range broadcast {
			rep.Skipped = append(rep.Skipped, scanner.Skipped{Address: a.String(), Reason: "broadcast address"})
		}
	}

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		err = enc.Encode(rep)
	} else {
		err = rep.WriteText(stdout, useColor(stdout, *noColor), textWidth(stdout))
	}
	if err != nil {
		return fail("writing output: %s", scanner.Clean(err.Error(), 200))
	}
	if !rep.Complete {
		return 2
	}
	return 0
}
