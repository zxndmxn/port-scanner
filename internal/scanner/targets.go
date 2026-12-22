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
