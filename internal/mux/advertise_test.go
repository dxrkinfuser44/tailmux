package mux

import (
	"net/netip"
	"testing"
)

func TestAdvertised(t *testing.T) {
	for _, bad := range []TailnetConfig{
		{AdvertiseRoutes: []string{"nope"}},
		{AdvertiseRoutes: []string{"10.0.0.1/24"}},
		{AdvertiseRoutes: []string{"0.0.0.0/0"}},
		{AdvertiseRoutes: []string{"100.64.0.0/10"}},
		{AdvertiseRoutes: []string{"100.0.0.0/8"}},
		{AdvertiseRoutes: []string{"127.0.0.0/8"}},
		{SSH: true, ShieldsUp: true},
		{AdvertiseExitNode: true, ShieldsUp: true},
	} {
		if err := bad.checkInbound(); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
	cfg := TailnetConfig{AdvertiseRoutes: []string{"10.1.0.0/16"}, AdvertiseExitNode: true}
	routes, err := cfg.advertised()
	if err != nil || len(routes) != 3 {
		t.Fatal(routes, err)
	}
	for ip, want := range map[string]bool{"10.1.2.3": true, "1.1.1.1": true, "127.0.0.1": false, "100.64.0.1": false, "169.254.169.254": false} {
		if got := routedThrough(routes, netip.MustParseAddr(ip)); got != want {
			t.Errorf("routedThrough(%s) = %v", ip, got)
		}
	}
}
