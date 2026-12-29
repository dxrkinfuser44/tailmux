package mux

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"

	"tailscale.com/net/tsaddr"
	"tailscale.com/tsnet"
	"tailscale.com/types/nettype"
	"tailscale.com/wgengine/netstack"
)

// unroutable are the ranges a subnet route may not touch.
var unroutable = []netip.Prefix{
	tsaddr.CGNATRange(), tsaddr.TailscaleULARange(),
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("::/127"), netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("ff00::/8"),
}

// advertised is the routes this machine offers to the tailnet.
func (t *TailnetConfig) advertised() ([]netip.Prefix, error) {
	var routes []netip.Prefix
	for _, s := range t.AdvertiseRoutes {
		p, err := netip.ParsePrefix(s)
		switch {
		case err != nil:
			return nil, fmt.Errorf("advertise_routes: %w", err)
		case p != p.Masked():
			return nil, fmt.Errorf("advertise_routes: %s has host bits set; did you mean %s?", p, p.Masked())
		case p.Bits() == 0:
			return nil, errors.New("advertise_routes: use advertise_exit_node for a default route")
		case slices.ContainsFunc(unroutable, p.Overlaps):
			return nil, fmt.Errorf("advertise_routes: %s overlaps Tailscale, loopback, link-local or multicast addresses", p)
		}
		routes = append(routes, p)
	}
	if t.AdvertiseExitNode {
		routes = append(routes, tsaddr.AllIPv4(), tsaddr.AllIPv6())
	}
	return routes, nil
}

// routedThrough reports whether a connection for dst is one to pass on
// to another host, rather than one for this machine.
func routedThrough(routes []netip.Prefix, dst netip.Addr) bool {
	if tsaddr.IsTailscaleIP(dst) || dst.IsLoopback() || dst.IsLinkLocalUnicast() || dst.IsMulticast() || dst.IsUnspecified() {
		return false
	}
	return slices.ContainsFunc(routes, func(p netip.Prefix) bool { return p.Contains(dst) })
}

// forwardRoutes has netstack forward TCP and UDP for the advertised
// routes itself. tsnet would otherwise refuse anything without a
// listener. Call it right after Start, before routes are advertised.
func forwardRoutes(srv *tsnet.Server, routes []netip.Prefix) error {
	impl, ok := srv.Sys().Netstack.GetOK()
	if !ok {
		return errors.New("no netstack to forward routes with")
	}
	ns, ok := impl.(*netstack.Impl)
	if !ok {
		return fmt.Errorf("unexpected netstack %T", impl)
	}
	tcp, udp := ns.GetTCPHandlerForFlow, ns.GetUDPHandlerForFlow
	ns.GetTCPHandlerForFlow = func(src, dst netip.AddrPort) (func(net.Conn), bool) {
		if routedThrough(routes, dst.Addr()) {
			return nil, false
		}
		return tcp(src, dst)
	}
	ns.GetUDPHandlerForFlow = udpHandler(udp, routes)
	return nil
}

type udpFlowHandler = func(src, dst netip.AddrPort) (func(nettype.ConnPacketConn), bool)

func udpHandler(next udpFlowHandler, routes []netip.Prefix) udpFlowHandler {
	return func(src, dst netip.AddrPort) (func(nettype.ConnPacketConn), bool) {
		if routedThrough(routes, dst.Addr()) {
			return nil, false
		}
		return next(src, dst)
	}
}
