package iplist

import (
	"net/netip"
	"testing"
)

func TestParsePrefix(t *testing.T) {
	tests := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{in: "10.0.0.0/8", want: "10.0.0.0/8"},
		{in: "10.1.2.3/8", want: "10.0.0.0/8"},
		{in: "192.168.1.10", want: "192.168.1.10/32"},
		{in: " 2001:db8::1 ", want: "2001:db8::1/128"},
		{in: "2001:db8::/32", want: "2001:db8::/32"},
		{in: "::ffff:10.0.0.1", want: "10.0.0.1/32"},
		{in: "::ffff:10.0.0.0/104", want: "10.0.0.0/8"},
		{in: "", wantErr: true},
		{in: "10.0.0.0/33", wantErr: true},
		{in: "not-an-ip", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			got, err := ParsePrefix(tt.in)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %v", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got.String() != tt.want {
				t.Fatalf("got %s, want %s", got, tt.want)
			}
		})
	}
}

func TestContains(t *testing.T) {
	l := MustParse("10.0.0.0/8", "203.0.113.7", "2001:db8::/48")
	tests := []struct {
		ip   string
		want bool
	}{
		{"10.20.30.40", true},
		{"11.0.0.1", false},
		{"203.0.113.7", true},
		{"203.0.113.8", false},
		{"::ffff:10.0.0.9", true},
		{"2001:db8:0:1::5", true},
		{"2001:db9::1", false},
	}
	for _, tt := range tests {
		if got := l.Contains(netip.MustParseAddr(tt.ip)); got != tt.want {
			t.Errorf("Contains(%s) = %v, want %v", tt.ip, got, tt.want)
		}
	}
}

func TestNilAndInvalid(t *testing.T) {
	var l *List
	if l.Contains(netip.MustParseAddr("1.1.1.1")) {
		t.Fatal("nil list must not contain anything")
	}
	if l.Len() != 0 {
		t.Fatal("nil list must have zero length")
	}
	if MustParse("0.0.0.0/0").Contains(netip.Addr{}) {
		t.Fatal("zero addr must never match")
	}
	if _, err := Parse([]string{"10.0.0.0/8", "bad"}); err == nil {
		t.Fatal("expected error for bad entry")
	}
}
