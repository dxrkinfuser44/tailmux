package mux

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"path"
	"slices"
	"strings"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn"
)

// serveLocalAPI passes /tailnets/{name}/localapi/... through to that
// tailnet's own LocalAPI, the API the tailscale CLI talks to, so
// `tailmux cli` can run any tailscale command against any tailnet.
// Streams (watch-ipn-bus) and upgrades (the dial behind `tailscale nc`)
// pass through too.
func (m *Mux) serveLocalAPI(w http.ResponseWriter, r *http.Request) {
	if !guard(w, r) {
		return
	}
	t := m.Tailnet(r.PathValue("name"))
	if t == nil {
		http.Error(w, "no tailnet "+r.PathValue("name"), http.StatusNotFound)
		return
	}
	t.startMu.Lock()
	lc := t.lc
	t.startMu.Unlock()
	if lc == nil {
		http.Error(w, t.cfg.Name+" hasn't started", http.StatusServiceUnavailable)
		return
	}
	if !allowLocalAPI(w, r, r.PathValue("path"), func() (*ipn.Prefs, error) {
		return lc.GetPrefs(r.Context())
	}) {
		return
	}
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = "http"
			pr.Out.URL.Host = apitype.LocalAPIHost
			pr.Out.URL.Path = "/localapi/" + r.PathValue("path")
			pr.Out.URL.RawPath = ""
			pr.Out.Host = apitype.LocalAPIHost
			pr.Out.Header.Del("X-Tailmux")
			if pr.Out.Header.Get("Upgrade") != "" {
				// ReverseProxy sends "Upgrade"; LocalAPI only takes "upgrade".
				pr.Out.Header.Set("Connection", "upgrade")
			}
		},
		Transport:     &http.Transport{DialContext: lc.Dial, DisableKeepAlives: true},
		FlushInterval: -1,
	}
	rp.ServeHTTP(w, r)
}

// allowLocalAPI refuses requests that would turn on the SSH server or add
// advertised routes. Any local user can reach this API, while the daemon
// runs as root: those are set in the config file only. r.Body is left
// readable.
func allowLocalAPI(w http.ResponseWriter, r *http.Request, p string, current func() (*ipn.Prefs, error)) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		return true
	}
	trimmed := strings.TrimSuffix(p, "/")
	if path.Clean(trimmed) != trimmed {
		http.Error(w, "bad path", http.StatusBadRequest)
		return false
	}
	if trimmed != "v0/prefs" && trimmed != "v0/start" {
		return true
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return false
	}
	r.Body = io.NopCloser(bytes.NewReader(body))

	var ssh bool
	var routes []netip.Prefix
	// Decode the way LocalAPI itself does, so both read the same values.
	if trimmed == "v0/prefs" {
		var mp ipn.MaskedPrefs
		if err = json.NewDecoder(bytes.NewReader(body)).Decode(&mp); err == nil {
			ssh = mp.RunSSHSet && mp.RunSSH
			if mp.AdvertiseRoutesSet {
				routes = mp.AdvertiseRoutes
			}
		}
	} else {
		var o ipn.Options
		if err = json.NewDecoder(bytes.NewReader(body)).Decode(&o); err == nil && o.UpdatePrefs != nil {
			ssh, routes = o.UpdatePrefs.RunSSH, o.UpdatePrefs.AdvertiseRoutes
		}
	}
	if err != nil {
		http.Error(w, "bad JSON: "+err.Error(), http.StatusBadRequest)
		return false
	}
	if !ssh && len(routes) == 0 {
		return true
	}
	cur, err := current()
	if err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return false
	}
	added := slices.ContainsFunc(routes, func(p netip.Prefix) bool { return !slices.Contains(cur.AdvertiseRoutes, p) })
	if (ssh && !cur.RunSSH) || added {
		http.Error(w, "SSH and advertised routes can only be turned on in tailmux's config file", http.StatusForbidden)
		return false
	}
	return true
}
