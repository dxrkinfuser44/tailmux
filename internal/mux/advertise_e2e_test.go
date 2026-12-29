//go:build linux

package mux

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"os/user"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"tailscale.com/envknob"
	"tailscale.com/tailcfg"

	"github.com/GrowlyX/tailmux/internal/lab"
)

// A node configured as SSH server and subnet router really serves both.
func TestSSHAndSubnetRouter(t *testing.T) {
	ips, err := lanAddrs()
	if err != nil {
		t.Skip("no LAN address")
	}
	envknob.Setenv("TS_DISABLE_SSH_SERVER", "false")
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	f := lab.NewTailnet(t, "home")
	f.Control.SetSSHPolicy(&tailcfg.SSHPolicy{Rules: []*tailcfg.SSHRule{{
		Principals: []*tailcfg.SSHPrincipal{{Any: true}},
		SSHUsers:   map[string]string{"*": "=", "root": "root"},
		Action:     &tailcfg.SSHAction{Accept: true},
	}}})
	f.Control.DefaultNodeCapabilities = &tailcfg.NodeCapMap{tailcfg.CapabilitySSH: nil}

	// A service on the "LAN", reachable only as a routed destination.
	ln, err := net.Listen("tcp", net.JoinHostPort(ips[0].String(), "0"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			io.WriteString(c, "lan service")
			c.Close()
		}
	}()
	dst := netip.MustParseAddrPort(ln.Addr().String())
	route := netip.PrefixFrom(dst.Addr(), 32)

	cfg := TailnetConfig{Name: "home", State: "home", Hostname: "server", ControlURL: f.URL,
		SSH: true, AdvertiseRoutes: []string{route.String()}}
	server := newTailnet(cfg, 0, tailnetOpts{stateDir: t.TempDir()}, func() {})
	defer server.srv.Close()
	if err := server.start(ctx); err != nil {
		t.Fatal(err)
	}
	st, err := server.srv.Up(ctx)
	if err != nil {
		t.Fatal(err)
	}
	f.Control.SetSubnetRoutes(st.Self.PublicKey, []netip.Prefix{route})

	client, _ := f.Node(t, ctx, "client")
	lc, err := client.LocalClient()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lc.EditPrefs(ctx, acceptRoutesPrefs()); err != nil {
		t.Fatal(err)
	}
	dial := func(addr string) net.Conn {
		t.Helper()
		for {
			dctx, c := context.WithTimeout(ctx, 3*time.Second)
			conn, err := client.Dial(dctx, "tcp", addr)
			c()
			if err == nil {
				return conn
			}
			if ctx.Err() != nil {
				t.Fatalf("dial %s: %v", addr, err)
			}
			time.Sleep(500 * time.Millisecond)
		}
	}

	t.Run("subnet route", func(t *testing.T) {
		c := dial(dst.String())
		defer c.Close()
		c.SetDeadline(time.Now().Add(20 * time.Second))
		b, err := io.ReadAll(c)
		if string(b) != "lan service" {
			t.Fatalf("got %q, %v", b, err)
		}
	})

	t.Run("tailscale ssh", func(t *testing.T) {
		me, err := user.Current()
		if err != nil {
			t.Fatal(err)
		}
		addr := net.JoinHostPort(st.TailscaleIPs[0].String(), "22")
		c := dial(addr)
		defer c.Close()
		c.SetDeadline(time.Now().Add(30 * time.Second))
		conn, chans, reqs, err := ssh.NewClientConn(c, addr, &ssh.ClientConfig{User: me.Username, HostKeyCallback: ssh.InsecureIgnoreHostKey()})
		if err != nil {
			t.Fatal(err)
		}
		s, err := ssh.NewClient(conn, chans, reqs).NewSession()
		if err != nil {
			t.Fatal(err)
		}
		var errOut bytes.Buffer
		s.Stderr = &errOut
		out, err := s.Output("echo over-tailscale-ssh")
		if err != nil || !strings.Contains(string(out), "over-tailscale-ssh") {
			t.Fatalf("got %q, %v, stderr %q", out, err, errOut.String())
		}
	})
}
