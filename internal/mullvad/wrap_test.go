package mullvad

import (
	"errors"
	"strings"
	"testing"
)

// fakeHost imitates the parts of ip and nft the Wrapper uses.
type fakeHost struct {
	official, script string
	passing          bool
	mullvad          bool
	ours             bool // our nft table
	rules            map[string][]string
}

func (h *fakeHost) run(stdin string, argv ...string) (string, error) {
	cmd := strings.Join(argv, " ")
	switch {
	case cmd == "nft list tables":
		out := ""
		if h.mullvad {
			out += "table inet mullvad\n"
		}
		if h.ours {
			out += "table inet " + nftTable + "\n"
		}
		return out, nil
	case strings.HasPrefix(cmd, "nft list table inet"):
		return h.script, nil
	case strings.HasSuffix(cmd, "route show table 52"):
		return h.official, nil
	case argv[0] == "iptables":
		switch argv[2] {
		case "-C":
			if !h.passing {
				return "", errors.New("no rule")
			}
		case "-I":
			h.passing = true
		case "-D":
			h.passing = false
		}
		return "", nil
	case cmd == "nft -f -":
		h.script = stdin
		h.ours = true
		return "", nil
	case strings.HasPrefix(cmd, "nft delete"):
		h.ours = false
		return "", nil
	case argv[0] == "ip" && argv[3] == "add":
		h.rules[argv[1]] = append(h.rules[argv[1]], cmd)
		return "", nil
	case argv[0] == "ip" && argv[3] == "del":
		if len(h.rules[argv[1]]) == 0 {
			return "", errors.New("no such rule")
		}
		h.rules[argv[1]] = h.rules[argv[1]][1:]
		return "", nil
	case cmd == "ip -4 rule show":
		return "0: from all lookup local\n" + strings.Repeat("90: from all lookup main proto 199\n", len(h.rules["-4"])) + "100: from all lookup main\n", nil
	case cmd == "ip -6 rule show":
		return "0: from all lookup local\n" + strings.Repeat("90: from all lookup main proto 199\n", len(h.rules["-6"])) + "100: from all lookup main\n", nil
	}
	return "", errors.New("unexpected: " + cmd)
}

func TestFollowsMullvad(t *testing.T) {
	h := &fakeHost{rules: map[string][]string{}}
	exit := false
	w := New()
	w.run = h.run
	w.v6 = func() bool { return true }
	w.tun, w.exit = func() string { return "tailmux0" }, func() bool { return exit }

	check := func(active bool, rules int) {
		t.Helper()
		w.Sync()
		if got := w.Status(); got.Active != active || got.Error != "" {
			t.Fatalf("status %+v, want active=%v", got, active)
		}
		if len(h.rules["-4"]) != rules || len(h.rules["-6"]) != rules || h.ours != active {
			t.Fatalf("rules %d/%d table %v, want %d", len(h.rules["-4"]), len(h.rules["-6"]), h.ours, rules)
		}
	}
	check(false, 0)
	h.mullvad = true
	check(true, 2)
	exit = true
	check(true, 4)
	h.rules["-4"] = nil // flushed by something else
	check(true, 4)
	// The official client starts: its interface and routes join in.
	h.official = "100.64.0.9 dev tailscale0\n"
	check(true, 5)
	if !strings.Contains(h.script, `oifname "tailscale0"`) {
		t.Fatal(h.script)
	}
	if !h.passing {
		t.Fatal("official client's firewall still drops tailmux's replies")
	}
	h.official = ""
	check(true, 4)
	h.mullvad = false
	check(false, 0)
}
