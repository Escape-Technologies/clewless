package proxy

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"time"
)

// Samples comes from the existing route discovery pass. Only the server
// banner, content type and limited page samples are exposed to the caller.
type Samples struct {
	Server, ContentType string
	NotFound            []byte
	AssetDir, Title     string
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
