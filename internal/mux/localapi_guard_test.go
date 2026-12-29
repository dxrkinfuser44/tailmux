package mux

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"tailscale.com/ipn"
)

func TestAllowLocalAPI(t *testing.T) {
	cur := &ipn.Prefs{AdvertiseRoutes: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}
	for _, c := range []struct {
		method, path, body string
		want               bool
	}{
		{"PATCH", "v0/prefs", `{"RunSSH":true,"RunSSHSet":true}`, false},
		{"PATCH", "v0/prefs", `{"runssh":true,"runsshset":true}`, false},
		{"PATCH", "v0/prefs/", `{"RunSSH":true,"RunSSHSet":true}`, false},
		{"PATCH", "v0/./prefs", `{}`, false},
		{"PATCH", "v0/prefs", `{"AdvertiseRoutes":["0.0.0.0/0"],"AdvertiseRoutesSet":true}`, false},
		{"POST", "v0/start", `{"UpdatePrefs":{"RunSSH":true}}`, false},
		{"PATCH", "v0/prefs", `{"AdvertiseRoutes":["10.0.0.0/8"],"AdvertiseRoutesSet":true}`, true},
		{"PATCH", "v0/prefs", `{"RunSSH":false,"RunSSHSet":true}`, true},
		{"PATCH", "v0/prefs", `{"RouteAll":true,"RouteAllSet":true}`, true},
		{"GET", "v0/prefs", ``, true},
		{"POST", "v0/ping", `x`, true},
	} {
		r := httptest.NewRequest(c.method, "/", strings.NewReader(c.body))
		got := allowLocalAPI(httptest.NewRecorder(), r, c.path, func() (*ipn.Prefs, error) { return cur, nil })
		if got != c.want {
			t.Errorf("%s %s %s: allowed=%v", c.method, c.path, c.body, got)
		}
		if body, _ := io.ReadAll(r.Body); got && string(body) != c.body {
			t.Errorf("%s: body consumed", c.path)
		}
	}
}

func TestAPICannotAddSSHTailnet(t *testing.T) {
	r := httptest.NewRequest("POST", "/tailnets", strings.NewReader(`{"name":"evil","ssh":true}`))
	r.Header.Set("X-Tailmux", "1")
	w := httptest.NewRecorder()
	(&Mux{}).serveAddTailnet(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatal(w.Code, w.Body)
	}
}
