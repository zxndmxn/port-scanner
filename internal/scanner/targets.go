package scanner

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// maxHostBits caps a CIDR target at 256 addresses: an IPv4 /24, IPv6 /120.
const maxHostBits = 8

// Resolve turns a host name, address or CIDR range into the addresses to scan.
// A name with several addresses is scanned on one of them (IPv4 first); the
// others are returned in skipped.
func Resolve(ctx context.Context, target string) (addrs, skipped []netip.Addr, err error) {
	if strings.Contains(target, "/") {
		addrs, err = expand(target)
		return addrs, nil, err
	}
	if a, err := netip.ParseAddr(target); err == nil {
		if !validZone(a.Zone()) {
			return nil, nil, fmt.Errorf("invalid IPv6 zone in %s", Clean(target, 100))
		}
		return []netip.Addr{a}, nil, nil
	}
	if target == "" {
		return nil, nil, errors.New("empty target")
	}
	found, err := net.DefaultResolver.LookupNetIP(ctx, "ip", target)
	if err != nil {
		return nil, nil, fmt.Errorf("cannot resolve %s: %s", Clean(target, 100), Clean(err.Error(), 200))
	}
	if len(found) == 0 {
		return nil, nil, fmt.Errorf("no address for %s", Clean(target, 100))
	}
	pick := 0
	for i, a := range found {
		if a.Unmap().Is4() {
			pick = i
			break
		}
	}
	for i, a := range found {
		if i != pick {
			skipped = append(skipped, a.Unmap())
		}
	}
	return []netip.Addr{found[pick].Unmap()}, skipped, nil
}

// validZone accepts what an interface name or index can look like.
func validZone(zone string) bool {
	for _, r := range zone {
		if r <= ' ' || r > '~' || r == '[' || r == ']' {
			return false
		}
	}
	return true
}

// SplitBroadcast removes the broadcast addresses of the IPv4 networks this
// machine is on. Linux refuses a TCP connection to them. local is the output of
// net.InterfaceAddrs.
func SplitBroadcast(hosts []netip.Addr, local []net.Addr) (rest, broadcast []netip.Addr) {
	found := map[netip.Addr]bool{netip.AddrFrom4([4]byte{255, 255, 255, 255}): true}
	for _, l := range local {
		n, ok := l.(*net.IPNet)
		if !ok {
			continue
		}
		ip, mask := n.IP.To4(), n.Mask
		ones, bits := mask.Size()
		// /31 and /32 have no broadcast address.
		if ip == nil || bits != 32 || ones > 30 {
			continue
		}
		var b [4]byte
		for i := range b {
			b[i] = ip[i] | ^mask[i]
		}
		found[netip.AddrFrom4(b)] = true
	}
	for _, h := range hosts {
		if found[h] {
			broadcast = append(broadcast, h)
		} else {
			rest = append(rest, h)
		}
	}
	return rest, broadcast
}

func expand(cidr string) ([]netip.Addr, error) {
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		return nil, fmt.Errorf("invalid CIDR range %q", Clean(cidr, 60))
	}
	if p.Addr().BitLen()-p.Bits() > maxHostBits {
		limit := "/24"
		if p.Addr().Is6() {
			limit = "/120"
		}
		return nil, fmt.Errorf("range %s is too large: the largest allowed is %s (256 addresses)", p, limit)
	}
	var out []netip.Addr
	for a := p.Masked().Addr(); a.IsValid() && p.Contains(a); a = a.Next() {
		out = append(out, a)
	}
	return out, nil
}
