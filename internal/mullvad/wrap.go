// Package mullvad makes tailmux work inside the official Mullvad VPN
// app's tunnel on Linux. It does not talk to Mullvad: the app keeps the
// account, relays, obfuscation and kill switch. tailmux only arranges
// routing and firewall marks so that, while Mullvad is on, Tailscale's
// packets travel through its tunnel and apps can still reach the TUN.
package mullvad

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// Mullvad's routing table and the mark on its own packets (the same
	// number, "mole" in ASCII).
	mullvadTable = "1836018789"
	mullvadMark  = "0x6d6f6c65"
	// The mark tailscale puts on its own sockets.
	tailscaleMark = "0x80000/0xff0000"
	// tailmux's exit node table (internal/tun).
	exitTable = "5280"
	// ctMark is the conntrack mark Mullvad's firewall accepts for split
	// tunneled connections.
	ctMark = "0x00000f41"
	// ruleProto tags our ip rules, so removing them can never touch
	// Mullvad's otherwise identical ones.
	ruleProto = "199"
	// officialTable is where the official Tailscale client puts its routes.
	officialTable = "52"
	nftTable      = "tailmux_mullvad"
)

// Status is what `tailmux status` reports.
type Status struct {
	Active bool   `json:"active"` // Mullvad's firewall is up and tailmux is wrapped in it
	Error  string `json:"error,omitempty"`
}

// Wrapper keeps the rules in step with the Mullvad app.
type Wrapper struct {
	tun  func() string // TUN interface name, "" without TUN mode
	exit func() bool   // whether all traffic is routed into the TUN

	run func(stdin string, argv ...string) (string, error)
	v6  func() bool // whether the kernel has IPv6

	mu      sync.Mutex
	applied state
	status  Status
	passed  string // TUN let past the official client's firewall
}

// passRule lets replies from tailmux's tailnets past the official client's
// firewall, which drops Tailscale addresses arriving on any interface but
// its own. RETURN only skips that chain: the rest of the firewall applies.
func passRule(op, tun string) []string {
	return []string{"iptables", "-w", op, "ts-input", "-i", tun, "-m", "comment", "--comment", "tailmux", "-j", "RETURN"}
}

// pass keeps passRule in place while the official client is running.
func (w *Wrapper) pass(tun, official string) {
	if tun == "" || official == "" {
		return
	}
	if _, err := w.run("", passRule("-C", tun)...); err == nil {
		w.passed = tun
		return
	}
	// Fails when the official client leaves the firewall alone.
	if _, err := w.run("", passRule("-I", tun)...); err == nil {
		w.passed = tun
	}
}

func (w *Wrapper) unpass() {
	if w.passed != "" {
		w.run("", passRule("-D", w.passed)...)
		w.passed = ""
	}
}

type state struct {
	active, exit bool
	tun          string
	// The official Tailscale client's interfaces, space separated, and
	// whether it is using an exit node.
	official     string
	officialExit bool
}

// interfaces are the ones Mullvad's firewall must let through.
func (s state) interfaces() []string {
	names := strings.Fields(s.official)
	if s.tun != "" {
		names = append([]string{s.tun}, names...)
	}
	return names
}

// official reads the official client's routes, if it is running.
func (w *Wrapper) official(tun string) (names string, exit bool) {
	var devs []string
	for _, fam := range w.families() {
		out, err := w.run("", "ip", fam, "route", "show", "table", officialTable)
		if err != nil {
			continue // no such table
		}
		for line := range strings.Lines(out) {
			f := strings.Fields(line)
			i := slices.Index(f, "dev")
			if i < 0 || i+1 >= len(f) || f[i+1] == tun {
				continue
			}
			exit = exit || f[0] == "default"
			if !slices.Contains(devs, f[i+1]) {
				devs = append(devs, f[i+1])
			}
		}
	}
	slices.Sort(devs)
	return strings.Join(devs, " "), exit
}

// New returns a Wrapper that runs ip and nft.
func New() *Wrapper {
	return &Wrapper{
		tun:  func() string { return "" },
		exit: func() bool { return false },
		run:  runCommand,
		v6:   hasIPv6,
	}
}

func runCommand(stdin string, argv ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s: %w: %s", strings.Join(argv, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// Follow tells the Wrapper about the TUN device once there is one.
func (w *Wrapper) Follow(tun func() string, exit func() bool) {
	w.mu.Lock()
	w.tun, w.exit = tun, exit
	w.mu.Unlock()
	w.Sync()
}

// Status is the result of the last Sync.
func (w *Wrapper) Status() Status {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.status
}

// Start applies the rules once, then follows the Mullvad app until the
// returned stop function is called, which removes them.
func (w *Wrapper) Start() (stop func()) {
	w.mu.Lock()
	w.remove() // left over from a crash
	w.mu.Unlock()
	w.Sync()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				w.Sync()
			}
		}
	}()
	return func() {
		cancel()
		<-done
		w.mu.Lock()
		defer w.mu.Unlock()
		w.remove()
		w.unpass()
		w.applied = state{}
	}
}

// Sync brings the rules in line with what Mullvad and the TUN are doing.
func (w *Wrapper) Sync() {
	w.mu.Lock()
	defer w.mu.Unlock()

	tables, err := w.run("", "nft", "list", "tables")
	if err != nil {
		w.report(Status{Error: "cannot read the firewall: " + err.Error()})
		return
	}
	tun := w.tun()
	official, officialExit := w.official(tun)
	// With or without Mullvad.
	w.pass(tun, official)
	lines := strings.Split(tables, "\n")
	want := state{active: slices.Contains(lines, "table inet mullvad")}
	if want.active {
		want.tun = tun
		want.exit = tun != "" && w.exit()
		want.official, want.officialExit = official, officialExit
	}
	if want == w.applied && w.intact(want, lines) {
		return
	}
	w.remove()
	w.applied = state{}
	if !want.active {
		w.report(Status{})
		return
	}
	if err := w.apply(want); err != nil {
		w.remove() // half a setup is worse than none; retried next tick
		w.report(Status{Error: err.Error()})
		return
	}
	w.applied = want
	w.report(Status{Active: true})
}

func (w *Wrapper) report(s Status) {
	if s != w.status {
		switch {
		case s.Error != "":
			log.Printf("mullvad: %s", s.Error)
		case s.Active:
			log.Printf("mullvad: on; Tailscale traffic goes through its tunnel")
		default:
			log.Printf("mullvad: off; Tailscale traffic goes direct")
		}
	}
	w.status = s
}

// rules lists our ip rules in evaluation order. Each takes the same
// priority, which place picks; the kernel keeps equal priorities in the
// order they were added.
func rules(s state) [][]string {
	r := [][]string{
		// Mullvad's own packets (and apps it excludes) stay out of
		// tailmux's exit node.
		{"fwmark", mullvadMark, "lookup", "main"},
		// Tailscale's packets go into the Mullvad tunnel. While it is
		// connecting the table is empty and Mullvad's firewall rejects
		// them, so nothing leaves outside the tunnel.
		{"fwmark", tailscaleMark, "lookup", mullvadTable},
	}
	if s.exit || s.officialExit {
		// The local network stays reachable past an exit node.
		r = append(r, []string{"lookup", "main", "suppress_prefixlength", "0"})
	}
	if s.official != "" {
		// The official client's routes, ahead of Mullvad's catch-all.
		r = append(r, []string{"not", "fwmark", tailscaleMark, "lookup", officialTable})
	}
	if s.exit {
		// The same rule internal/tun uses, moved ahead of Mullvad's.
		r = append(r, []string{"not", "fwmark", tailscaleMark, "lookup", exitTable})
	}
	return r
}

// nftScript lets apps use the TUN devices despite Mullvad's kill switch.
// The mark is cleared again before NAT, so Mullvad doesn't masquerade
// these packets as split tunneled ones.
func nftScript(devs []string) string {
	var out, post, pre strings.Builder
	for _, dev := range devs {
		fmt.Fprintf(&out, "\t\toifname %q ct mark set %s\n", dev, ctMark)
		fmt.Fprintf(&post, "\t\toifname %q ct mark %s ct mark set 0\n", dev, ctMark)
		fmt.Fprintf(&pre, "\t\tiifname %q ct mark set %s\n", dev, ctMark)
	}
	return fmt.Sprintf(`table inet %s {
	chain output {
		type filter hook output priority -10; policy accept;
%s	}
	chain postrouting {
		type filter hook postrouting priority 50; policy accept;
%s	}
	chain prerouting {
		type filter hook prerouting priority -10; policy accept;
%s	}
}
`, nftTable, out.String(), post.String(), pre.String())
}

func (w *Wrapper) apply(s state) error {
	if devs := s.interfaces(); len(devs) > 0 {
		if _, err := w.run(nftScript(devs), "nft", "-f", "-"); err != nil {
			return err
		}
	}
	for _, fam := range w.families() {
		pref, err := w.place(fam)
		if err != nil {
			return err
		}
		for _, r := range rules(s) {
			argv := append([]string{"ip", fam, "rule", "add", "pref", strconv.Itoa(pref)}, r...)
			argv = append(argv, "protocol", ruleProto)
			if _, err := w.run("", argv...); err != nil {
				return err
			}
		}
	}
	return nil
}

// priorities reads the ip rules: ours, and the lowest priority of
// anyone else's (the local table's 0 aside).
func (w *Wrapper) priorities(fam string) (ours []int, lowest int, err error) {
	out, err := w.run("", "ip", fam, "rule", "show")
	if err != nil {
		return nil, 0, err
	}
	lowest = 32766 // the main table
	for line := range strings.Lines(out) {
		n, rest, _ := strings.Cut(line, ":")
		pref, err := strconv.Atoi(n)
		switch {
		case err != nil || pref == 0:
		case slices.Contains(strings.Fields(rest), ruleProto):
			ours = append(ours, pref)
		default:
			lowest = min(lowest, pref)
		}
	}
	return ours, lowest, nil
}

// place picks a priority ahead of every other rule. It must not be 0:
// the kernel gives a rule added without one, as Mullvad's are, the lowest
// existing priority minus one, and nothing could ever get in front of a
// rule at 0. The gap lets us move in front again after Mullvad reconnects.
func (w *Wrapper) place(fam string) (int, error) {
	_, lowest, err := w.priorities(fam)
	if err != nil {
		return 1, err
	}
	if lowest <= 1 {
		return 1, errors.New("another program's ip rule is at priority 1 or lower; restart the Mullvad app")
	}
	return max(lowest-10, 1), nil
}

// intact reports whether what apply added is still there and still ahead
// of everything else.
func (w *Wrapper) intact(s state, tables []string) bool {
	if !s.active {
		return true
	}
	if devs := s.interfaces(); len(devs) > 0 {
		if !slices.Contains(tables, "table inet "+nftTable) {
			return false
		}
		// All the rules, not just an empty table.
		out, err := w.run("", "nft", "list", "table", "inet", nftTable)
		if err != nil || strings.Count(out, "ct mark set") != 3*len(devs) {
			return false
		}
		for _, dev := range devs {
			if strings.Count(out, strconv.Quote(dev)) != 3 {
				return false
			}
		}
	}
	for _, fam := range w.families() {
		ours, lowest, err := w.priorities(fam)
		if err != nil || len(ours) != len(rules(s)) || slices.Max(ours) >= lowest {
			return false
		}
	}
	return true
}

// families are the address families the kernel has policy routing for.
func (w *Wrapper) families() []string {
	if !w.v6() {
		return []string{"-4"}
	}
	return []string{"-4", "-6"}
}

func hasIPv6() bool {
	_, err := os.Stat("/proc/net/if_inet6")
	return err == nil
}

// Cleanup removes what a crashed run may have left behind.
func (w *Wrapper) Cleanup() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.remove()
}

func (w *Wrapper) remove() {
	for _, fam := range []string{"-4", "-6"} {
		for range 16 {
			if _, err := w.run("", "ip", fam, "rule", "del", "protocol", ruleProto); err != nil {
				break
			}
		}
	}
	w.run("", "nft", "delete", "table", "inet", nftTable) // fails if absent
}
