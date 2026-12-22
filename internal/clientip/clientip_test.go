package clientip

import (
	"net/http/httptest"
	"testing"

	"github.com/LorieL06/loriel-shield/internal/iplist"
)

func TestClientIP(t *testing.T) {
	r := New(iplist.MustParse("10.0.0.0/8", "2001:db8:ffff::/48"))
	tests := []struct {
		name   string
		remote string
		xff    []string
		want   string
	}{
		{"direct client without header", "203.0.113.5:4242", nil, "203.0.113.5"},
		{"spoofed xff from untrusted peer is ignored", "203.0.113.5:4242", []string{"1.1.1.1"}, "203.0.113.5"},
		{"spoofed chain from untrusted peer is ignored", "198.51.100.9:80", []string{"10.0.0.1, 127.0.0.1"}, "198.51.100.9"},
		{"trusted proxy forwards client", "10.0.0.2:5000", []string{"203.0.113.77"}, "203.0.113.77"},
		{"rightmost untrusted wins over spoofed left side", "10.0.0.2:5000", []string{"6.6.6.6, 203.0.113.77"}, "203.0.113.77"},
		{"skips chained trusted proxies", "10.0.0.2:5000", []string{"203.0.113.77, 10.1.1.1, 10.2.2.2"}, "203.0.113.77"},
		{"multiple header lines are joined", "10.0.0.2:5000", []string{"6.6.6.6", "203.0.113.77, 10.9.9.9"}, "203.0.113.77"},
		{"all hops trusted returns leftmost", "10.0.0.2:5000", []string{"10.5.5.5, 10.6.6.6"}, "10.5.5.5"},
		{"trusted peer without header", "10.0.0.2:5000", nil, "10.0.0.2"},
		{"garbage hop stops the walk", "10.0.0.2:5000", []string{"203.0.113.77, nonsense"}, "10.0.0.2"},
		{"garbage behind a trusted hop", "10.0.0.2:5000", []string{"evil, 10.3.3.3"}, "10.3.3.3"},
		{"empty hop stops the walk", "10.0.0.2:5000", []string{"203.0.113.77,,"}, "10.0.0.2"},
		{"hop with port", "10.0.0.2:5000", []string{"203.0.113.77:51234"}, "203.0.113.77"},
		{"ipv6 hop in brackets", "10.0.0.2:5000", []string{"[2001:db8::1]"}, "2001:db8::1"},
		{"ipv6 hop with port", "10.0.0.2:5000", []string{"[2001:db8::1]:443"}, "2001:db8::1"},
		{"ipv6 trusted peer", "[2001:db8:ffff::10]:443", []string{"2001:db8:1::5"}, "2001:db8:1::5"},
		{"mapped ipv4 peer is unmapped", "[::ffff:10.0.0.2]:5000", []string{"203.0.113.77"}, "203.0.113.77"},
		{"mapped ipv4 hop is unmapped", "10.0.0.2:5000", []string{"::ffff:203.0.113.77"}, "203.0.113.77"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "/", nil)
			req.RemoteAddr = tt.remote
			for _, v := range tt.xff {
				req.Header.Add("X-Forwarded-For", v)
			}
			if got := r.ClientIP(req).String(); got != tt.want {
				t.Fatalf("got %s, want %s", got, tt.want)
			}
		})
	}
}

func TestNoTrustedProxiesMeansPeerOnly(t *testing.T) {
	r := New(nil)
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "10.0.0.2:5000"
	req.Header.Set("X-Forwarded-For", "1.2.3.4")
	if got := r.ClientIP(req).String(); got != "10.0.0.2" {
		t.Fatalf("got %s", got)
	}
	if r.PeerTrusted(req) {
		t.Fatal("no proxy is trusted")
	}
}

func TestPeerAddr(t *testing.T) {
	tests := map[string]string{
		"192.0.2.1:80":         "192.0.2.1",
		"[2001:db8::1]:80":     "2001:db8::1",
		"[fe80::1%eth0]:80":    "fe80::1",
		"192.0.2.1":            "192.0.2.1",
		"@":                    "invalid IP",
		"":                     "invalid IP",
		"[::ffff:192.0.2.1]:1": "192.0.2.1",
	}
	for in, want := range tests {
		if got := PeerAddr(in).String(); got != want {
			t.Errorf("PeerAddr(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestPeerTrusted(t *testing.T) {
	r := New(iplist.MustParse("127.0.0.0/8"))
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	if !r.PeerTrusted(req) {
		t.Fatal("loopback must be trusted")
	}
	req.RemoteAddr = "8.8.8.8:1234"
	if r.PeerTrusted(req) {
		t.Fatal("public ip must not be trusted")
	}
}
