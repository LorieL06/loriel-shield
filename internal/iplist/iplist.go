package iplist

import (
	"fmt"
	"net/netip"
	"strings"
)

type List struct {
	prefixes []netip.Prefix
}

func Parse(entries []string) (*List, error) {
	l := &List{prefixes: make([]netip.Prefix, 0, len(entries))}
	for _, entry := range entries {
		p, err := ParsePrefix(entry)
		if err != nil {
			return nil, err
		}
		l.prefixes = append(l.prefixes, p)
	}
	return l, nil
}

func MustParse(entries ...string) *List {
	l, err := Parse(entries)
	if err != nil {
		panic(err)
	}
	return l
}

func ParsePrefix(entry string) (netip.Prefix, error) {
	entry = strings.TrimSpace(entry)
	if entry == "" {
		return netip.Prefix{}, fmt.Errorf("empty address")
	}
	if strings.Contains(entry, "/") {
		p, err := netip.ParsePrefix(entry)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("invalid cidr %q", entry)
		}
		if p.Addr().Is4In6() && p.Bits() >= 96 {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		return p.Masked(), nil
	}
	addr, err := netip.ParseAddr(entry)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid ip %q", entry)
	}
	addr = addr.Unmap().WithZone("")
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

func (l *List) Contains(addr netip.Addr) bool {
	if l == nil || !addr.IsValid() {
		return false
	}
	addr = addr.Unmap().WithZone("")
	for _, p := range l.prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func (l *List) Len() int {
	if l == nil {
		return 0
	}
	return len(l.prefixes)
}
