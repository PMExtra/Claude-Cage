package cage

import (
	"context"
	"errors"
	"net"
	"net/netip"

	"github.com/Lee-xeo/Claude-Cage/internal/netguard"
)

func (c Config) routePrefix() (netip.Prefix, error) {
	switch c.RouteMode {
	case "", "block", "direct", "proxy":
	default:
		return netip.Prefix{}, errors.New("目标网段的连接方式无效")
	}
	if c.RouteCIDR == "" {
		return netip.Prefix{}, nil
	}
	if addr, err := netip.ParseAddr(c.RouteCIDR); err == nil && addr.Is4() {
		return netip.PrefixFrom(addr, 32), nil
	}
	prefix, err := netip.ParsePrefix(c.RouteCIDR)
	if err != nil || !prefix.Addr().Is4() || prefix != prefix.Masked() {
		return netip.Prefix{}, errors.New("请输入 IPv4 网络地址和前缀长度，例如 192.168.20.0/24")
	}
	return prefix, nil
}

var guestManagementIP = netip.MustParseAddr("192.168.5.2")

func (e *Egress) guestRoute(dst netip.AddrPort) string {
	ip := dst.Addr().Unmap()
	if !ip.Is4() || ip == guestManagementIP {
		return "block"
	}
	public := e.public.Allows("tcp", dst)
	if e.route.Contains(ip) {
		if (e.routeMode == "direct" || e.routeMode == "proxy") && (public || netguard.PrivatePeer(ip)) {
			return e.routeMode
		}
		return "block"
	}
	if public {
		return "proxy"
	}
	return "block"
}

// DialGuest applies the CIDR rule only to numeric workload traffic. Control
// requests and the DNS resolver continue to use the configured upstream.
func (e *Egress) DialGuest(ctx context.Context, network, address string) (net.Conn, error) {
	dst, err := netip.ParseAddrPort(address)
	if err != nil || (network != "tcp" && network != "tcp4") {
		return nil, ErrGateClosed
	}
	switch e.guestRoute(dst) {
	case "direct":
		return e.connect.DialContext(ctx, "tcp4", dst.String())
	case "proxy":
		return e.DialContext(ctx, network, address)
	default:
		return nil, ErrGateClosed
	}
}
