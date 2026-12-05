package cage

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
)

type routeDestinationRecorder struct {
	addresses []string
}

func (r *routeDestinationRecorder) DialContext(_ context.Context, _, addr string) (net.Conn, error) {
	r.addresses = append(r.addresses, addr)
	return nil, errors.New("stop after recording attempted connection")
}

func TestGuestCIDRRouting(t *testing.T) {
	const target = "192.168.231.91:8443"
	for _, tc := range []struct{ mode, wantDial string }{
		{"", ""}, {"block", ""}, {"direct", target}, {"proxy", "127.0.0.1:17896"},
	} {
		cfg := DefaultConfig()
		cfg.RouteRules = []RouteRule{{CIDR: "192.168.231.0/24", Mode: tc.mode}}
		e, err := NewEgress(cfg)
		if err != nil {
			t.Fatal(err)
		}
		r := new(routeDestinationRecorder)
		e.connect = r
		_, err = e.DialGuest(context.Background(), "tcp", target)
		if err == nil || e.Allows("tcp", netip.MustParseAddrPort(target)) != (tc.wantDial != "") {
			t.Fatalf("mode %q: unexpected policy or dial success", tc.mode)
		}
		if tc.wantDial == "" && len(r.addresses) != 0 || tc.wantDial != "" && (len(r.addresses) != 1 || r.addresses[0] != tc.wantDial) {
			t.Fatalf("mode %q dialed %v, want %q", tc.mode, r.addresses, tc.wantDial)
		}
		if e.Allows("udp", netip.MustParseAddrPort(target)) || e.Allows("tcp", netip.MustParseAddrPort("192.168.232.5:80")) {
			t.Fatal("CIDR rule authorized traffic outside its scope")
		}
	}
}

func TestGuestRouteImplicitHostPrefix(t *testing.T) {
	got, err := routePrefix("192.168.20.7")
	if err != nil || got != netip.MustParsePrefix("192.168.20.7/32") {
		t.Fatalf("implicit host prefix: got %v, %v", got, err)
	}
}

func TestGuestRouteLongestPrefixAndDuplicates(t *testing.T) {
	cfg := DefaultConfig()
	cfg.RouteRules = []RouteRule{
		{CIDR: "10.0.0.0/8", Mode: "direct"},
		{CIDR: "10.1.2.3", Mode: "block"},
		{CIDR: "10.1.0.0/16", Mode: "proxy"},
	}
	e, err := NewEgress(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for ip, want := range map[string]string{
		"10.1.2.3": "block", "10.1.1.1": "proxy", "10.2.3.4": "direct", "192.168.0.1": "",
	} {
		if got := e.matchingMode(netip.MustParseAddr(ip)); got != want {
			t.Errorf("route for %s = %q, want %q", ip, got, want)
		}
	}
	cfg.RouteRules = append(cfg.RouteRules, RouteRule{CIDR: "10.1.2.3/32", Mode: "direct"})
	if cfg.Validate() == nil {
		t.Fatal("accepted duplicate host prefix with conflicting mode")
	}
}
