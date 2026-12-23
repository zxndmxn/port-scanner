# port-scanner

**Which ports answer, which refuse, which stay silent, and what the open ones say.**

<img src="docs/hero.svg" width="480" alt="Four doors: two open, one closed, one unknown">

A TCP connect scanner for one host or up to a /24. One static Linux binary: no dependencies, no root, no telemetry.

## Try it

```
$ port-scanner -p 42022,42025,42080,42081,42443 127.0.0.1
127.0.0.1
  PORT       STATE     SERVICE        BANNER
  42022/tcp  open                     SSH-2.0-OpenSSH_9.6p1 demo
  42025/tcp  open                     220 demo ESMTP [31mred[0m
  42080/tcp  open
  42081/tcp  closed
  42443/tcp  filtered
  3 open, 1 closed, 1 filtered
```

Those are throwaway loopback listeners. The one on 42025 sends colour codes; the escape bytes are stripped before printing.

## Install

Download the binary and `SHA256SUMS` from the releases page, then:

```
sha256sum -c SHA256SUMS
install -Dm755 port-scanner-linux-amd64 ~/.local/bin/port-scanner
```

Or with Go 1.26.12+: `go install github.com/zxndmxn/port-scanner@v0.1.1`

## Use

```
port-scanner 127.0.0.1                  # top 100 ports
port-scanner -p 22,80,8000-8100 HOST
port-scanner --json 192.0.2.0/28
```

## The three states

| State | What happened |
|-------|---------------|
| open | The connection was accepted. |
| closed | The connection was refused: a TCP reset, or an ICMP port-unreachable reply. |
| filtered | No answer within `--timeout`, or an ICMP reply saying the host, network or protocol is unreachable or prohibited. It does not mean closed. |

## Limits

TCP only. No UDP, SYN scan, service or OS detection, or stealth. One attempt per port, so a lost packet reads as filtered. Every connection shows up in the target's logs.

<details>
<summary><b>All flags, ranges and exit codes</b></summary>

```
port-scanner [flags] HOST|CIDR
```

| Flag | Default | Meaning |
|------|---------|---------|
| `-p list` | | Ports and ranges, for example `22,80,8000-8100`. |
| `--top N` | 100 | The first N ports of the built-in list (1 to 100). Not with `-p`. |
| `--workers N` | 100 | Connections in flight at once (1 to 1000). |
| `--rate N` | 500 | New connections per second across all hosts (1 to 5000). |
| `--timeout d` | 1s | Connect timeout (1ms to 30s). |
| `--banner-timeout d` | 1s | How long to wait for a banner (1ms to 30s). |
| `--json` | | Print one JSON object. Never coloured. |
| `--no-color` | | No colour. Also off when piped, with `NO_COLOR` set or `TERM=dumb`. |
| `--version` | | Print the version. |

Flags go before the target. A host name with several addresses is scanned on one
of them, IPv4 first, and the others are named on stderr. A range is scanned in
full, including the network address. The broadcast address of a network this
machine is on cannot take a TCP connection, so it is listed as skipped. When a
range has several hosts, only those with an open port are listed; the rest are
counted.

Closed and filtered ports get their own rows when a host has 20 or fewer of that
state. Above that they are counted, and `--json` lists them as ranges in
`closed_ports` and `filtered_ports`.

**Exit codes:** `0` the scan finished, `2` usage error, a probe that could not
be made, output that could not be written, or an interrupted scan. Open ports do not change the exit code.

</details>

<details>
<summary><b>States in detail, interrupts and banners</b></summary>

If this machine itself cannot make an attempt (no route to the network, no free
local ports), the port gets no state. The scan reports how many probes failed
and exits 2 instead of calling them filtered.

Ctrl+C stops the scan, prints what was found so far and exits 2, also when only
banners were still being read. Ports and hosts it never reached are counted as
not scanned, and `--json` says `"interrupted": true`. A second Ctrl+C kills it.

### Banners

Up to 256 bytes are read from each open port, until the first newline or the
banner timeout. Control, formatting and blank characters are removed. Text
output cuts a banner to fit the terminal width, or `COLUMNS`, or 80 columns when
there is neither, and ends it with `…`. `--json` keeps all of it. Nothing is ever
sent, so services that wait for the client to speak first, such as HTTP and TLS,
show no banner.

</details>

<details>
<summary><b>Compared with nmap</b></summary>

All 65535 ports on 127.0.0.1, `port-scanner --rate 5000 -p 1-65535` against
`nmap -sT -Pn -n -p-` (nmap 7.94SVN): the same open ports, the same one
filtered port and the same number closed. A short list on `::1` matched too.

Where the two differ:

- **Speed.** nmap took 3 s; this took 13 s, which is the rate limit (65535
  connections at 5000 per second). At the default rate it is about 2 minutes.
- **Retries.** nmap retries a port that does not answer. This makes one attempt,
  so a lost packet on a real network shows as filtered.
- **Order.** nmap shuffles ports. This goes in the order given.

</details>

<details>
<summary><b>Every limit, and the top-ports list</b></summary>

- TCP only. No UDP, no SYN scan, no service or OS detection, no stealth or
  evasion features. Every connection shows up in the target's logs.
- No host discovery: each address in a range is probed even if nothing is there,
  and reads as filtered.
- One target per run. IPv6 ranges up to /120.
- A service that answers every port (a tarpit or some firewalls) makes every
  port look open.
- Linux only.

The 100 ports, their order and their short names were written by hand for this
project (`internal/scanner/services.go`) and are under the same MIT license. The
order is a judgment call, not measured data. It is deliberately not taken from
nmap's `nmap-services` file, which is under the Nmap Public Source License.

SERVICE is what usually listens on that port number. It is not detected.

</details>

<details>
<summary><b>Build and test</b></summary>

```
go vet ./...
go test -race ./...
```

Tests connect only to listeners they start on the loopback address. The `::1`
test is skipped on a machine without IPv6.

To rebuild a release binary byte for byte, use a clean checkout of its tag:

```
git checkout v0.1.1
GOTOOLCHAIN=go1.26.12 CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
  go build -trimpath -ldflags "-s -w -X main.version=v0.1.1" -o port-scanner-linux-amd64 .
```

</details>

---

Use it only on systems you own or are authorized to test.

By [zxndmxn](https://github.com/zxndmxn) · [kamas.dev](https://kamas.dev) · [MIT](LICENSE)
