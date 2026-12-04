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
		cfg.RouteCIDR, cfg.RouteMode = "192.168.231.0/24", tc.mode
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
	cfg := DefaultConfig()
	cfg.RouteCIDR = "192.168.20.7"
	got, err := cfg.routePrefix()
	if err != nil || got != netip.MustParsePrefix("192.168.20.7/32") {
		t.Fatalf("implicit host prefix: got %v, %v", got, err)
	}
}
