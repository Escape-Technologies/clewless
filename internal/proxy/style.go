// SPDX-License-Identifier: MIT

package proxy

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// Samples comes from the existing route discovery pass. Only the server
// banner, content type and limited page samples are exposed to the caller.
type Samples struct {
	Server, ContentType string
	NotFound            []byte
	AssetDir, Title     string

	// PageHeaders and APIHeaders are the upstream's own response headers
	// (security headers, Via, Server) on a page and on a missing API route,
	// limited to styleHeaders, so decoys answer with the same set.
	PageHeaders, APIHeaders http.Header

	// APIPrefix is where the upstream's API lives when it publishes no
	// spec (e.g. /api/v1), learned from its SPA bundle or a probe.
	APIPrefix string
}

// styleHeaders are the response headers a decoy copies from the upstream.
// Nothing request-specific or secret: no cookies, dates, lengths or ids.
var styleHeaders = []string{"Server", "Via", "Strict-Transport-Security", "X-Frame-Options", "X-Content-Type-Options",
	"Referrer-Policy", "Permissions-Policy", "Content-Security-Policy", "Cross-Origin-Opener-Policy",
	"Cross-Origin-Resource-Policy", "Cross-Origin-Embedder-Policy", "X-XSS-Protection", "X-Powered-By"}

func styleOf(h http.Header) http.Header {
	out := http.Header{}
	for _, k := range styleHeaders {
		if v := h.Get(k); v != "" && len(v) <= 512 && !strings.ContainsAny(v, "\r\n") {
			out.Set(k, v)
		}
	}
	return out
}

// apiProbePath is a path under the spec's most common two-segment prefix
// (e.g. /api/v1) that the upstream does not serve, or "" without a spec.
func (rt *routes) apiProbePath(nonce string) string {
	count := map[string]int{}
	best, n := "", 0
	for _, t := range rt.api {
		if len(t) < 2 {
			continue
		}
		k := "/" + t[0]
		if t[1] != wild && len(t) > 2 {
			k += "/" + t[1]
		}
		if t[0] == wild || strings.Contains(k, wild) {
			continue
		}
		count[k]++
		if count[k] > n || (count[k] == n && k < best) {
			best, n = k, count[k]
		}
	}
	if best == "" {
		return ""
	}
	return best + "/" + nonce
}

// Discover prepares this listener before its decoys are built. New reuses
// the discovered routes, so learning style needs no additional requests.
func (c *Config) Discover(ctx context.Context) (Samples, error) {
	var s Samples
	if c.Upstream == nil || c.Upstream.Host == "" || (c.Upstream.Scheme != "http" && c.Upstream.Scheme != "https") {
		return s, fmt.Errorf("upstream must be an absolute http(s) URL")
	}
	rt := newRoutes(c.Spec, c.Upstream, &http.Client{
		Timeout:       15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	})
	if err := rt.discover(ctx, &s); err != nil {
		return Samples{}, err
	}
	c.discovered = rt
	return s, nil
}

var pageTitle = regexp.MustCompile(`(?i)<title>\s*([a-z][a-z0-9 -]{1,60})</title>`)
var staticFile = regexp.MustCompile(`(?i)<(?:script|link)[^>]*?\s(?:src|href)\s*=\s*["']((?:/[a-z0-9_-]+)+/)[a-z0-9_.-]+\.(?:js|css)(?:[?#"'])`)
