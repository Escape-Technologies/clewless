// SPDX-License-Identifier: MIT

package dashboard

import (
	_ "embed"
	"encoding/json"
	"net"
	"net/http"
	"strings"
)

var (
	//go:embed static/index.html
	indexHTML string
	//go:embed static/app.js
	appJS string
	//go:embed static/app.css
	appCSS string
)

// ServeHTTP serves the page (GET /, /app.js, /app.css) and the JSON snapshot
// it polls (GET /api/state). Only loopback names and IP literals are accepted
// as Host, so a DNS-rebinding page in the operator's browser cannot read it.
func (d *Dashboard) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'self'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
	if !localHost(r.Host) {
		http.Error(w, "forbidden host", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var body, ctype string
	switch r.URL.Path {
	case "/":
		body, ctype = indexHTML, "text/html; charset=utf-8"
	case "/app.js":
		body, ctype = appJS, "text/javascript; charset=utf-8"
	case "/app.css":
		body, ctype = appCSS, "text/css; charset=utf-8"
	case "/api/state":
		h.Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(d.snapshot()) // escapes <, > and & as <...
		return
	default:
		http.NotFound(w, r)
		return
	}
	h.Set("Content-Type", ctype)
	_, _ = w.Write([]byte(body))
}

func localHost(hostport string) bool {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		host = hostport
	}
	host = strings.ToLower(strings.Trim(host, "[]"))
	return net.ParseIP(host) != nil || host == "localhost" || strings.HasSuffix(host, ".localhost")
}
