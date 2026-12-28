package mux

import (
	"log"
	"os"
	"testing"

	"tailscale.com/cmd/tailscaled/childproc"
	"tailscale.com/ipn"
)

// The SSH server re-executes the running binary, here the test binary.
func TestMain(m *testing.M) {
	if len(os.Args) > 2 && os.Args[1] == "be-child" {
		if err := childproc.Code[os.Args[2]](os.Args[3:]); err != nil {
			log.Fatal(err)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func acceptRoutesPrefs() *ipn.MaskedPrefs {
	return &ipn.MaskedPrefs{Prefs: ipn.Prefs{RouteAll: true}, RouteAllSet: true}
}
