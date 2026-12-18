// SPDX-License-Identifier: MIT

package proxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

// routes knows which request paths belong to the upstream application, so
// that a decoy never shadows something real. A path is real when it matches
// a path template of the OpenAPI spec, a page the upstream declares (home,
// links on the home page, sitemap entries, robots.txt Allow lines,
// client-side routes of the SPA bundle), or, when a decoy claims it, when the upstream serves something
// there other than its catch-all fallback.
type routes struct {
	api   []template // OpenAPI path templates: always proxied untouched
	pages []template // declared pages and SPA routes, discovered at startup

	upstream *url.URL
	client   *http.Client
	fallback *fingerprint // what the upstream serves for a path it does not know
	robots   bool         // the upstream serves its own robots.txt

	mu     sync.Mutex
	probed map[string]bool
}

// template is a path split into segments; a wild segment matches any one
// non-empty segment ("{id}" in OpenAPI, ":id" in React Router).
type template []string

const wild = "\x00"

const maxProbed = 10000

func newRoutes(spec map[string]any, upstream *url.URL, client *http.Client) *routes {
	rt := &routes{upstream: upstream, client: client, probed: map[string]bool{}}
	base := specBasePath(spec)
	paths, _ := spec["paths"].(map[string]any)
	for p := range paths {
		rt.api = append(rt.api, parseTemplate(base+p, "{"))
	}
	return rt
}

// specBasePath returns the path of servers[0].url (FastAPI and others
// sometimes mount the API under a prefix declared there).
func specBasePath(spec map[string]any) string {
	servers, _ := spec["servers"].([]any)
	if len(servers) == 0 {
		return ""
	}
	s, _ := servers[0].(map[string]any)
	raw, _ := s["url"].(string)
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(u.Path, "/")
}

func parseTemplate(p, param string) template {
	segs := strings.Split(strings.Trim(p, "/"), "/")
	for i, s := range segs {
		if strings.Contains(s, param) {
			segs[i] = wild
		}
	}
	return segs
}

func (t template) match(segs []string) bool {
	if len(t) != len(segs) {
		return false
	}
	for i, s := range t {
		if s == wild {
			if segs[i] == "" {
				return false
			}
			continue
		}
		if s != segs[i] {
			return false
		}
	}
	return true
}

func matchAny(ts []template, path string) bool {
	segs := strings.Split(strings.Trim(path, "/"), "/")
	for _, t := range ts {
		if t.match(segs) {
			return true
		}
	}
	return false
}

// isAPI reports whether path matches an OpenAPI template. A trailing slash is
// ignored on both sides because frameworks redirect between the two forms.
func (rt *routes) isAPI(path string) bool { return matchAny(rt.api, path) }

// isDeclared reports whether the upstream itself lists path: in its OpenAPI
// document or among its pages. It never contacts the upstream.
func (rt *routes) isDeclared(path string) bool {
	return rt.isAPI(path) || matchAny(rt.pages, path)
}

// isReal reports whether path belongs to the upstream. It may issue one
// cached GET to the upstream, so call it only for paths a decoy claims.
func (rt *routes) isReal(ctx context.Context, path string) bool {
	if rt.isDeclared(path) {
		return true
	}
	rt.mu.Lock()
	real, ok := rt.probed[path]
	rt.mu.Unlock()
	if ok {
		return real
	}
	real, err := rt.probe(ctx, path)
	if err != nil {
		return true // fail open: when in doubt, the real app answers
	}
	rt.mu.Lock()
	if len(rt.probed) < maxProbed {
		rt.probed[path] = real
	}
	rt.mu.Unlock()
	return real
}

// probe asks the upstream what it serves at path. The catch-all fallback
// (the SPA index on Example Shop, a 404 page elsewhere) and plain "not found"
// answers mean nothing
// real lives there; anything else, including redirects and auth errors, means
// something does.
func (rt *routes) probe(ctx context.Context, path string) (bool, error) {
	fp, err := rt.fetch(ctx, path, nil)
	if err != nil {
		return false, err
	}
	switch {
	case rt.fallback != nil && fp.same(rt.fallback):
		return false, nil
	case fp.status == http.StatusNotFound, fp.status == http.StatusMethodNotAllowed, fp.status == http.StatusGone:
		return false, nil
	}
	return true, nil
}

// discover records the upstream's fallback fingerprint and its declared
// pages. It runs once at startup and only when decoys are enabled.
func (rt *routes) discover(ctx context.Context, s *Samples) error {
	nonce := make([]byte, 8)
	_, _ = rand.Read(nonce)
	var fallback []byte
	fb, err := rt.fetch(ctx, "/"+hex.EncodeToString(nonce), &fallback)
	if err != nil {
		return fmt.Errorf("probe upstream fallback: %w", err)
	}
	rt.fallback = fb

	add := func(p string, param string) {
		rt.pages = append(rt.pages, parseTemplate(p, param))
	}
	add("/", "{")
	add("/index.html", "{")
	// The spec path is left to the probe: an upstream without a document may
	// get a decoy one.

	var index, robots, sitemap []byte
	home, _ := rt.fetch(ctx, "/", &index)
	if s != nil {
		s.Server = fb.server
		s.PageHeaders = styleOf(fb.header)
		if fb.status == http.StatusNotFound && len(fallback) <= 32768 {
			s.NotFound = bytes.ReplaceAll(fallback, []byte(hex.EncodeToString(nonce)), []byte("missing"))
			s.ContentType = fb.contentType
		}
		if home != nil && home.status == 200 {
			if s.Server == "" {
				s.Server = home.server
			}
			if m := pageTitle.FindSubmatch(index); m != nil {
				s.Title = strings.TrimSpace(string(m[1]))
			}
			if m := staticFile.FindSubmatch(index); m != nil {
				s.AssetDir = string(m[1])
			}
		}
	}
	// Pages the home page links to (server-rendered sites declare their
	// routes this way).
	for _, m := range hrefAttr.FindAllSubmatch(index, -1) {
		if p, ok := rt.localPath(string(m[1])); ok {
			add(p, "{")
		}
	}
	if fp, err := rt.fetch(ctx, "/robots.txt", &robots); err == nil && fp.status == http.StatusOK {
		rt.robots = true
		for _, p := range robotsAllow(robots) {
			add(p, "{")
		}
	}
	if fp, err := rt.fetch(ctx, "/sitemap.xml", &sitemap); err == nil && fp.status == http.StatusOK {
		for _, m := range sitemapLoc.FindAllSubmatch(sitemap, -1) {
			if p, ok := rt.localPath(string(m[1])); ok {
				add(p, "{")
			}
		}
	}
	// Client-side routes live in the SPA bundle; a reload on one of them must
	// still reach the app.
	for _, m := range scriptSrc.FindAllSubmatch(index, -1) {
		p, ok := rt.localPath(string(m[1]))
		if !ok {
			continue
		}
		var js []byte
		if fp, err := rt.fetch(ctx, p, &js); err != nil || fp.status != http.StatusOK || fp.same(rt.fallback) {
			continue
		}
		for _, r := range spaRoute.FindAllSubmatch(js, -1) {
			add(string(r[1]), ":")
		}
		if s != nil && s.APIPrefix == "" && len(rt.api) == 0 {
			if m := bundleAPIBase.FindSubmatch(js); m != nil {
				s.APIPrefix = string(m[1])
			}
		}
	}
	if s != nil {
		rt.learnAPI(ctx, s, hex.EncodeToString(nonce))
	}
	return nil
}

// learnAPI records the upstream's API headers and, without a spec, where its
// API lives: the base URL the SPA bundle calls, or else the highest /api/vN/
// that answers with something other than the catch-all or a 404. Only that
// prefix is kept, never the routes under it.
func (rt *routes) learnAPI(ctx context.Context, s *Samples, nonce string) {
	if len(rt.api) == 0 && s.APIPrefix == "" {
		for n := 1; n <= 4; n++ {
			p := "/api/v" + strconv.Itoa(n)
			fp, err := rt.fetch(ctx, p+"/", nil)
			if err != nil || fp.same(rt.fallback) {
				continue
			}
			switch fp.status {
			case http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusGone:
			default:
				s.APIPrefix = p
			}
		}
	}
	probe := rt.apiProbePath(nonce)
	if probe == "" && s.APIPrefix != "" {
		probe = s.APIPrefix + "/" + nonce
	}
	if probe != "" {
		if api, err := rt.fetch(ctx, probe, nil); err == nil && api.status == http.StatusNotFound {
			s.APIHeaders = styleOf(api.header)
		}
	}
}

var (
	sitemapLoc = regexp.MustCompile(`<loc>\s*([^<\s]+)\s*</loc>`)
	scriptSrc  = regexp.MustCompile(`<script[^>]+src="([^"]+)"`)
	hrefAttr   = regexp.MustCompile(`<a\s[^>]*href="([^"]+)"`)
	// React Router route objects compile to path:"/x/:id" in minified bundles.
	spaRoute = regexp.MustCompile(`path:"(/[^"*]*)"`)
	// An API client's base URL, e.g. baseURL:"/api/v1" or fetch(`/api/v2/...`).
	bundleAPIBase = regexp.MustCompile("[\"'`](/api/v[0-9]{1,2})[\"'`/]")
)

func robotsAllow(b []byte) []string {
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok || !strings.EqualFold(strings.TrimSpace(k), "allow") {
			continue
		}
		v = strings.TrimSpace(v)
		if strings.HasPrefix(v, "/") && !strings.ContainsAny(v, "*$") {
			out = append(out, v)
		}
	}
	return out
}

// localPath returns the path of ref if it is relative or points at the
// upstream host.
func (rt *routes) localPath(ref string) (string, bool) {
	u, err := url.Parse(ref)
	if err != nil {
		return "", false
	}
	if u.Host != "" && !strings.EqualFold(u.Host, rt.upstream.Host) {
		return "", false
	}
	if !strings.HasPrefix(u.Path, "/") {
		return "", false
	}
	return u.Path, true
}

// fingerprint identifies a response well enough to recognise the upstream's
// catch-all fallback.
type fingerprint struct {
	server, contentType string
	status              int
	ctype               string
	etag                string
	sum                 [32]byte
	header              http.Header
}

func (f *fingerprint) same(o *fingerprint) bool {
	if o == nil || f.status != o.status || f.ctype != o.ctype {
		return false
	}
	if f.etag != "" && f.etag == o.etag {
		return true
	}
	return f.sum == o.sum
}

const maxProbeBody = 4 << 20

// fetch GETs path on the upstream without following redirects. If body is
// non-nil it receives the (decompressed) response body.
func (rt *routes) fetch(ctx context.Context, path string, body *[]byte) (*fingerprint, error) {
	u := *rt.upstream
	u.Path = strings.TrimSuffix(u.Path, "/") + path
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := rt.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxProbeBody))
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, err
	}
	if body != nil {
		*body = b
	}
	ct, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	return &fingerprint{
		status:      resp.StatusCode,
		server:      resp.Header.Get("Server"),
		contentType: resp.Header.Get("Content-Type"),
		ctype:       ct,
		etag:        resp.Header.Get("ETag"),
		sum:         sha256.Sum256(b),
		header:      resp.Header,
	}, nil
}
