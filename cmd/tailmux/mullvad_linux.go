package main

import (
	"log"
	"os"

	"tailscale.com/cmd/tailscaled/childproc"
	"tailscale.com/net/netns"

	"github.com/GrowlyX/tailmux/internal/mullvad"
	"github.com/GrowlyX/tailmux/internal/mux"
)

// beChild runs the helper processes the Tailscale SSH server starts by
// re-executing this binary (`tailmux be-child ssh ...`).
func beChild(args []string) bool {
	if len(args) < 2 || args[0] != "be-child" {
		return false
	}
	run, ok := childproc.Code[args[1]]
	if !ok {
		log.Fatalf("unknown be-child mode %q", args[1])
	}
	if err := run(args[2:]); err != nil {
		log.Fatal(err)
	}
	os.Exit(0)
	return true
}

// mullvadWrapper prepares for the Mullvad app before any tailnet starts.
// Without root there are no rules to add; instead tsnet's sockets are
// left unmarked and unbound, so they follow the system's routing, which
// is Mullvad's tunnel while it is on.
func mullvadWrapper(cfg *mux.Config) *mullvad.Wrapper {
	if !cfg.MullvadEnabled() {
		if privileged() {
			mullvad.New().Cleanup()
		}
		return nil
	}
	if !privileged() {
		netns.SetEnabled(false)
		return nil
	}
	return mullvad.New()
}
