package cage

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/Lee-xeo/Claude-Cage/internal/netguard"
	"github.com/gaissmai/bart"
)

type RouteRule struct {
	CIDR string `json:"cidr"`
	Mode string `json:"mode"`
}

func routePrefix(cidr string) (netip.Prefix, error) {
	cidr = strings.TrimSpace(cidr)
	if addr, err := netip.ParseAddr(cidr); err == nil && addr.Is4() {
		return netip.PrefixFrom(addr, 32), nil
	}
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil || !prefix.Addr().Is4() || prefix != prefix.Masked() {
		return netip.Prefix{}, errors.New("请输入 IPv4 网络地址和前缀长度，例如 192.168.20.0/24")
	}
	return prefix, nil
}

func (c Config) compileRoutes() (*bart.Table[string], error) {
	routes := new(bart.Table[string])
	for _, rule := range c.RouteRules {
		prefix, err := routePrefix(rule.CIDR)
		if err != nil {
			return nil, err
		}
		if _, exists := routes.Get(prefix); exists {
			return nil, fmt.Errorf("CIDR 重复：%s", prefix)
		}
		mode := rule.Mode
		switch mode {
		case "":
			mode = "block"
		case "block", "direct", "proxy":
		default:
			return nil, errors.New("目标网段的连接方式无效")
		}
		routes.Insert(prefix, mode)
	}
	return routes, nil
}

func (e *Egress) matchingMode(ip netip.Addr) string {
	if e.routes == nil {
		return ""
	}
	mode, _ := e.routes.Lookup(ip)
	return mode
}

var guestManagementIP = netip.MustParseAddr("192.168.5.2")

func (e *Egress) guestRoute(dst netip.AddrPort) string {
	ip := dst.Addr().Unmap()
	if !ip.Is4() || ip == guestManagementIP {
		return "block"
	}
	public := e.public.Allows("tcp", dst)
	if mode := e.matchingMode(ip); mode != "" {
		if (mode == "direct" || mode == "proxy") && (public || netguard.PrivatePeer(ip)) {
			return mode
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
