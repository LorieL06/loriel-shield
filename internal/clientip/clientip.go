package clientip

import (
	"net/http"
	"net/netip"
	"strings"

	"github.com/LorieL06/loriel-shield/internal/iplist"
)

type Resolver struct {
	trusted *iplist.List
}

func New(trusted *iplist.List) *Resolver {
	return &Resolver{trusted: trusted}
}

func (r *Resolver) PeerTrusted(req *http.Request) bool {
	return r.trusted.Contains(PeerAddr(req.RemoteAddr))
}

func (r *Resolver) ClientIP(req *http.Request) netip.Addr {
	peer := PeerAddr(req.RemoteAddr)
	if !peer.IsValid() || !r.trusted.Contains(peer) {
		return peer
	}
	hops := forwardedHops(req.Header.Values("X-Forwarded-For"))
	client := peer
	for i := len(hops) - 1; i >= 0; i-- {
		addr, ok := parseHop(hops[i])
		if !ok {
			return client
		}
		client = addr
		if !r.trusted.Contains(addr) {
			return addr
		}
	}
	return client
}

func PeerAddr(remoteAddr string) netip.Addr {
	if ap, err := netip.ParseAddrPort(remoteAddr); err == nil {
		return ap.Addr().Unmap().WithZone("")
	}
	if a, err := netip.ParseAddr(remoteAddr); err == nil {
		return a.Unmap().WithZone("")
	}
	return netip.Addr{}
}

func forwardedHops(values []string) []string {
	var hops []string
	for _, v := range values {
		for part := range strings.SplitSeq(v, ",") {
			hops = append(hops, strings.TrimSpace(part))
		}
	}
	return hops
}

func parseHop(hop string) (netip.Addr, bool) {
	if hop == "" {
		return netip.Addr{}, false
	}
	if a, err := netip.ParseAddr(hop); err == nil {
		return a.Unmap().WithZone(""), true
	}
	if ap, err := netip.ParseAddrPort(hop); err == nil {
		return ap.Addr().Unmap().WithZone(""), true
	}
	if strings.HasPrefix(hop, "[") && strings.HasSuffix(hop, "]") {
		if a, err := netip.ParseAddr(hop[1 : len(hop)-1]); err == nil {
			return a.Unmap().WithZone(""), true
		}
	}
	return netip.Addr{}, false
}
