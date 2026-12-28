package mullvad

import (
	"context"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
)

// TestAgainstKillSwitch runs the real ip and nft commands next to a
// replica of the Mullvad app's routing rules and firewall. It rewrites
// the network configuration, so run it only in a throwaway namespace:
//
//	go test -c -o /tmp/m.test ./internal/mullvad &&
//	sudo unshare -n env TAILMUX_NETNS_TEST=1 /tmp/m.test -test.v
func TestAgainstKillSwitch(t *testing.T) {
	if os.Getenv("TAILMUX_NETNS_TEST") == "" {
		t.Skip("set TAILMUX_NETNS_TEST=1 inside an empty network namespace")
	}
	if ifs, _ := net.Interfaces(); len(ifs) > 1 {
		t.Fatal("not an empty network namespace; refusing to change it")
	}
	sh := func(script string) {
		t.Helper()
		if out, err := exec.Command("sh", "-ec", script).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v: %s", script, err, out)
		}
	}
	sh(`ip link set lo up
for d in eth0 wg0-mullvad tailmux0; do ip tuntap add mode tun $d; ip link set $d up; done
ip addr add 192.0.2.2/24 dev eth0; ip addr add 10.64.0.9/32 dev wg0-mullvad; ip addr add 198.18.0.2/32 dev tailmux0
ip route add default dev eth0
ip route add 198.18.0.0/15 dev tailmux0
ip route add default dev tailmux0 table 5280`)

	connect := func() {
		sh(`ip route replace default dev wg0-mullvad table 1836018789
ip rule add not fwmark 0x6d6f6c65 lookup 1836018789
ip rule add lookup main suppress_prefixlength 0
nft -f - <<'END'
table inet mullvad {
	chain output {
		type filter hook output priority 0; policy drop;
		oifname "lo" accept
		ct mark 0x00000f41 accept
		meta mark 0x6d6f6c65 accept
		oifname "wg0-mullvad" ip daddr 10.64.0.1 udp dport 53 accept
		udp dport 53 reject
		oifname "wg0-mullvad" accept
		reject
	}
}
END`)
	}
	// Like the app, delete by content, not priority, so its suppress rule
	// may take ours with it.
	disconnect := func() {
		sh(`nft delete table inet mullvad
ip rule del not fwmark 0x6d6f6c65 lookup 1836018789
ip rule del lookup main suppress_prefixlength 0
ip route flush table 1836018789`)
	}

	// send reports the interface a UDP packet with this mark is routed
	// to, or "blocked" if the firewall rejects it.
	send := func(mark int, dst string) string {
		t.Helper()
		args := []string{"route", "get", strings.Split(dst, ":")[0]}
		if mark != 0 {
			args = append(args, "mark", map[int]string{0x80000: "0x80000", 0x6d6f6c65: "0x6d6f6c65"}[mark])
		}
		out, err := exec.Command("ip", args...).CombinedOutput()
		if err != nil {
			return "unroutable"
		}
		_, dev, _ := strings.Cut(string(out), "dev ")
		dev, _, _ = strings.Cut(dev, " ")
		d := net.Dialer{Control: func(_, _ string, c syscall.RawConn) error {
			return c.Control(func(fd uintptr) {
				if mark != 0 {
					syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, mark)
				}
			})
		}}
		conn, err := d.DialContext(context.Background(), "udp", dst)
		if err != nil {
			return "blocked"
		}
		defer conn.Close()
		if _, err := conn.Write([]byte("x")); err != nil {
			return "blocked"
		}
		return dev
	}
	const (
		ts     = 0x80000
		relay  = "203.0.113.7:41641"
		fakeIP = "198.18.0.1:443"
		dns    = "198.18.0.1:53"
		web    = "203.0.113.50:443"
	)
	exit := false
	w := New()
	w.tun, w.exit = func() string { return "tailmux0" }, func() bool { return exit }
	expect := func(what string, mark int, dst, want string) {
		t.Helper()
		if got := send(mark, dst); got != want {
			rules, _ := exec.Command("ip", "rule").Output()
			t.Errorf("%s: got %s, want %s\n%s", what, got, want, rules)
		}
	}
	sync := func() {
		t.Helper()
		w.Sync()
		if e := w.Status().Error; e != "" {
			t.Fatal(e)
		}
	}

	sync()
	expect("off: tailscale", ts, relay, "eth0")

	connect()
	// tailmux's TUN rule, added with Mullvad already on.
	sh(`ip rule add pref 5205 fwmark 0x80000/0xff0000 lookup main`)
	expect("without the wrapper, tailscale", ts, relay, "blocked")
	expect("without the wrapper, TUN", 0, fakeIP, "blocked")

	// Mullvad connected first, then twice more after our rules exist,
	// which is where it places its rules differently.
	for i := range 20 {
		if i > 0 {
			exit = i%2 == 0
			sync() // so Mullvad reconnects while our exit rules exist
			disconnect()
			connect()
		}
		exit = false
		sync()
		expect("tailscale", ts, relay, "wg0-mullvad")
		expect("app to tailnet", 0, fakeIP, "tailmux0")
		expect("MagicDNS", 0, dns, "tailmux0")
		expect("ordinary traffic", 0, web, "wg0-mullvad")
		expect("mullvad's own packets", 0x6d6f6c65, relay, "eth0")
		exit = true
		sync()
		expect("exit node: ordinary traffic", 0, web, "tailmux0")
		expect("exit node: tailscale", ts, relay, "wg0-mullvad")
		expect("exit node: mullvad's own packets", 0x6d6f6c65, relay, "eth0")
	}

	// Connecting or blocked: the firewall is up with no tunnel route.
	exit = false
	sh(`ip route flush table 1836018789`)
	sync()
	expect("connecting: tailscale must not leak", ts, relay, "blocked")

	disconnect()
	sync()
	expect("off again: tailscale", ts, relay, "eth0")
	expect("off again: ordinary traffic", 0, web, "eth0")
	if out, _ := exec.Command("ip", "rule").Output(); strings.Contains(string(out), "proto") {
		t.Errorf("rules left behind:\n%s", out)
	}
}
