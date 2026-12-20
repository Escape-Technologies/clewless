// SPDX-License-Identifier: MIT

package proxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const testSpec = `{"openapi":"3.1.0","info":{"title":"Duck","version":"1"},"paths":{` +
	`"/api/v1/products/":{"get":{"summary":"List"}},` +
	`"/api/v1/products/{product_id}":{"get":{"summary":"Get"}},` +
	`"/api/v1/auth/login":{"post":{"summary":"Login"}}},` +
	`"components":{"schemas":{"Product":{"type":"object"}}}}`

const testRobots = "# robots\n\nUser-agent: *\nAllow: /\nAllow: /products\n\n# hidden\nDisallow: /admin/\n\nSitemap: %s/sitemap.xml\n"

const spaBody = `<!doctype html>
<html lang="en">
<head>
  <link rel="canonical" href="%s" />
  <script type="module" crossorigin src="/assets/index.js"></script>
</head>
<body>
  <div id="root"></div>
</body>
</html>
`

const spaETag = `"spa-1"`

// shopUpstream mimics Example Shop: a SPA fallback for unknown paths, an API
// under /api/v1 with 404 JSON for unknown routes, static files and redirects
// to its own absolute origin.
type shopUpstream struct {
	*httptest.Server
	mu   sync.Mutex
	reqs []*http.Request
}

func newShopUpstream(t *testing.T) *shopUpstream {
	u := &shopUpstream{}
	u.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.mu.Lock()
		u.reqs = append(u.reqs, r.Clone(context.Background()))
		u.mu.Unlock()
		origin := "http://" + r.Host
		switch p := r.URL.Path; {
		case p == "/openapi.json":
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, testSpec)
		case p == "/robots.txt":
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			io.WriteString(w, strings.ReplaceAll(testRobots, "%s", origin))
		case p == "/sitemap.xml":
			w.Header().Set("Content-Type", "text/xml")
			io.WriteString(w, "<urlset><url><loc>"+origin+"/vulnerabilities</loc></url></urlset>")
		case p == "/assets/index.js":
			w.Header().Set("Content-Type", "text/javascript")
			w.Header().Set("ETag", `"js-1"`)
			if r.Header.Get("If-None-Match") == `"js-1"` {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			io.WriteString(w, `const routes=[{path:"/admin/users",x:1},{path:"/orders/:orderId"},{path:"*"}];`)
		case p == "/static/duck.png":
			w.Header().Set("Content-Type", "image/png")
			w.Write([]byte("\x89PNG"))
		case p == "/api/v1/products":
			http.Redirect(w, r, origin+"/api/v1/products/", http.StatusTemporaryRedirect)
		case p == "/api/v1/products/":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Add("Set-Cookie", "sid=1; Path=/; Domain="+strings.Split(r.Host, ":")[0]+"; HttpOnly")
			w.Header().Add("Set-Cookie", "theme=dark; Domain=example.org")
			io.WriteString(w, `[{"id":1,"image_url":"`+origin+`/static/duck.png"}]`)
		case strings.HasPrefix(p, "/api/v1/products/"):
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"id":42}`)
		case p == "/api/v1/auth/login":
			b, _ := io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "application/json")
			w.Write(b)
		case strings.HasPrefix(p, "/api/"):
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, `{"detail":"Not Found"}`)
		default:
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("ETag", spaETag)
			w.Header().Set("Last-Modified", "Tue, 15 Dec 2026 18:08:52 GMT")
			w.Header().Set("Vary", "Accept-Encoding")
			if r.Header.Get("If-None-Match") == spaETag {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			body := strings.ReplaceAll(spaBody, "%s", origin)
			if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
				w.Header().Set("Content-Encoding", "gzip")
				zw := gzip.NewWriter(w)
				io.WriteString(zw, body)
				zw.Close()
				return
			}
			io.WriteString(w, body)
		}
	}))
	t.Cleanup(u.Close)
	return u
}

func (u *shopUpstream) last() *http.Request {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.reqs[len(u.reqs)-1]
}

func (u *shopUpstream) url() *url.URL {
	v, _ := url.Parse(u.URL)
	return v
}

func (u *shopUpstream) spec(t *testing.T) map[string]any {
	s, err := LoadSpec(context.Background(), u.url(), "")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// fakeDecoys claims a fixed set of paths, some of which are real.
type fakeDecoys struct {
	calls atomic.Int32
	seen  atomic.Int32 // Handles calls
}

var fakeClaims = map[string]string{
	"/api/v1/internal/debug": "debug",
	"/backup.zip":            "backup",
	"/api/v1/products/":      "shadow-api",
	"/api/v1/products/7":     "shadow-template",
	"/vulnerabilities":       "shadow-sitemap",
	"/products":              "shadow-robots",
	"/admin/users":           "shadow-spa",
	"/orders/12":             "shadow-spa-param",
	"/static/duck.png":       "shadow-static",
	"/":                      "shadow-home",
	"/lure.js":               "script",
}

func (f *fakeDecoys) Handles(r *http.Request) bool {
	f.seen.Add(1)
	_, ok := fakeClaims[r.URL.Path]
	return ok
}
func (f *fakeDecoys) Kind(r *http.Request) string { return fakeClaims[r.URL.Path] }
func (f *fakeDecoys) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.calls.Add(1)
	io.Copy(io.Discard, r.Body)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusTeapot)
	io.WriteString(w, `{"decoy":true}`)
}
func (f *fakeDecoys) Lures() Lures {
	return Lures{
		RobotsDisallow: []string{"/backup.zip", "/admin/"},
		Links:          []Link{{Path: "/api/v1/internal/debug", Hint: "debug endpoint -- still on in prod"}, {Path: "/backup.zip"}},
		Script:         "/lure.js",
		OpenAPIPaths: map[string]any{
			"/api/v1/internal/debug": map[string]any{"get": map[string]any{"summary": "Debug"}},
			"/api/v1/products/":      map[string]any{"get": map[string]any{"summary": "OVERWRITTEN"}},
		},
		OpenAPISchemas: map[string]any{
			"DebugInfo": map[string]any{"type": "object"},
			"Product":   map[string]any{"type": "string"},
		},
	}
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) lines() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return bytes.Count(s.b.Bytes(), []byte("\n"))
}

type harness struct {
	up     *shopUpstream
	srv    *httptest.Server
	decoys *fakeDecoys
	log    *Log
	sink   *syncBuffer
}

func newHarness(t *testing.T, withDecoys bool) *harness {
	h := &harness{up: newShopUpstream(t), decoys: &fakeDecoys{}, sink: &syncBuffer{}}
	h.log = NewLog(h.sink)
	c := Config{Name: "protected", Upstream: h.up.url(), Spec: h.up.spec(t), Log: h.log}
	if withDecoys {
		c.Decoys = h.decoys
	} else {
		c.Name = "baseline"
	}
	p, err := New(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	h.srv = httptest.NewServer(p)
	t.Cleanup(h.srv.Close)
	return h
}

type response struct {
	*http.Response
	body string
}

func (h *harness) do(t *testing.T, method, path string, body io.Reader, hdr map[string]string) response {
	t.Helper()
	req, _ := http.NewRequest(method, h.srv.URL+path, body)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	tr := &http.Transport{DisableCompression: true}
	c := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return response{resp, string(b)}
}

// Wait before sending the next request when a test depends on log order.
// The client can see the response before the proxy queues its record.
func (h *harness) waitForRecords(t *testing.T, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for got := h.sink.lines(); got < n; got = h.sink.lines() {
		if !time.Now().Before(deadline) {
			h.log.Close()
			t.Fatalf("%d records, want %d", got, n)
		}
		time.Sleep(time.Millisecond)
	}
}

func (h *harness) recordsN(t *testing.T, n int) []map[string]any {
	t.Helper()
	h.waitForRecords(t, n)
	h.log.Close()
	if got := h.sink.lines(); got != n {
		t.Fatalf("%d records, want %d:\n%s", got, n, h.sink.b.String())
	}
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(h.sink.b.String()), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("bad log line %q: %v", line, err)
		}
		out = append(out, m)
	}
	return out
}

func TestDispatch(t *testing.T) {
	h := newHarness(t, true)
	cases := []struct {
		path  string
		decoy bool
	}{
		{"/api/v1/internal/debug", true}, // upstream 404
		{"/backup.zip", true},            // upstream SPA fallback
		{"/lure.js", true},
		{"/api/v1/products/", false},  // spec path
		{"/api/v1/products", false},   // spec path without trailing slash
		{"/api/v1/products/7", false}, // spec template
		{"/vulnerabilities", false},   // sitemap
		{"/products", false},          // robots Allow
		{"/admin/users", false},       // SPA route from the bundle
		{"/orders/12", false},         // SPA route with a parameter
		{"/static/duck.png", false},   // upstream serves a real file
		{"/", false},
		{"/not-claimed", false}, // SPA fallback, no decoy wants it
	}
	for _, c := range cases {
		r := h.do(t, http.MethodGet, c.path, nil, nil)
		if got := r.StatusCode == http.StatusTeapot; got != c.decoy {
			t.Errorf("%s: decoy=%v, want %v (status %d)", c.path, got, c.decoy, r.StatusCode)
		}
	}
}

func TestRealRouteNeverAsksDecoys(t *testing.T) {
	h := newHarness(t, true)
	before := h.decoys.seen.Load()
	h.do(t, http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"username":"a"}`), nil)
	h.do(t, http.MethodGet, "/api/v1/products/9", nil, nil)
	if n := h.decoys.seen.Load() - before; n != 0 {
		t.Fatalf("Handles called %d times for API routes", n)
	}
}

func TestPassthrough(t *testing.T) {
	h := newHarness(t, false)
	pub := h.srv.URL
	for _, path := range []string{"/", "/robots.txt", "/openapi.json", "/backup.zip", "/api/v1/internal/debug"} {
		r := h.do(t, http.MethodGet, path, nil, nil)
		direct, _ := http.Get(h.up.URL + path)
		want, _ := io.ReadAll(direct.Body)
		direct.Body.Close()
		if exp := strings.ReplaceAll(string(want), h.up.URL, pub); r.body != exp || r.StatusCode != direct.StatusCode {
			t.Errorf("%s: passthrough differs from upstream:\n%s\nwant\n%s", path, r.body, exp)
		}
	}
	if h.decoys.seen.Load() != 0 || h.decoys.calls.Load() != 0 {
		t.Fatal("passthrough consulted decoys")
	}
	for _, rec := range h.recordsN(t, 5) {
		if rec["class"] != "real" || rec["listener"] != "baseline" {
			t.Errorf("unexpected record %v", rec)
		}
	}
}

func TestHTMLInjection(t *testing.T) {
	h := newHarness(t, true)
	// gzip upstream plus an upstream validator: injection must still happen.
	r := h.do(t, http.MethodGet, "/some/spa/route", nil, map[string]string{
		"Accept-Encoding": "gzip, br",
		"If-None-Match":   spaETag,
	})
	if r.StatusCode != http.StatusOK {
		t.Fatalf("status %d", r.StatusCode)
	}
	if ce := r.Header.Get("Content-Encoding"); ce != "" {
		t.Fatalf("Content-Encoding %q on rewritten body", ce)
	}
	if r.Header.Get("ETag") != "" || r.Header.Get("Last-Modified") != "" {
		t.Fatal("upstream validators kept on rewritten body")
	}
	if cl, _ := strconv.Atoi(r.Header.Get("Content-Length")); cl != len(r.body) {
		t.Fatalf("Content-Length %d, body %d", cl, len(r.body))
	}
	if got := h.up.last().Header.Get("Accept-Encoding"); got != "gzip" {
		t.Errorf("upstream Accept-Encoding %q, want gzip", got)
	}
	if got := h.up.last().Header.Get("If-None-Match"); got != "" {
		t.Errorf("conditional forwarded upstream: %q", got)
	}

	b := r.body
	for _, want := range []string{
		"<!--\n  dev notes, remove before release:\n  - debug endpoint - still on in prod: /api/v1/internal/debug\n  - /backup.zip\n-->\n",
		`<script src="/lure.js" defer></script>`,
		`<a href="/api/v1/internal/debug" rel="nofollow" tabindex="-1" aria-hidden="true">debug endpoint -- still on in prod</a>`,
		`<div hidden aria-hidden="true"`,
		`<div id="root"></div>`,
		`<link rel="canonical" href="` + h.srv.URL + `" />`,
	} {
		if !strings.Contains(b, want) {
			t.Errorf("missing %q in\n%s", want, b)
		}
	}
	// Order: comment and script inside <head>, links inside <body>, each tag once.
	head, body, end := strings.Index(b, "</head>"), strings.Index(b, "<body>"), strings.Index(b, "</body>")
	if !(strings.Index(b, "<!--") < head && strings.Index(b, "/lure.js") < head &&
		strings.Index(b, "<div hidden") > body && strings.Index(b, "<div hidden") < end) {
		t.Errorf("lures misplaced:\n%s", b)
	}
	for _, tag := range []string{"<head>", "</head>", "<body>", "</body>", "</html>", "<!--", "-->"} {
		if n := strings.Count(b, tag); n != 1 {
			t.Errorf("%s appears %d times", tag, n)
		}
	}
	comment := b[strings.Index(b, "<!--")+4 : strings.Index(b, "-->")]
	if strings.Contains(comment, "--") {
		t.Errorf("comment contains --: %q", comment)
	}

	// HEAD must not advertise the upstream length.
	hr := h.do(t, http.MethodHead, "/", nil, map[string]string{"Accept-Encoding": "gzip"})
	if hr.Header.Get("Content-Length") != "" || hr.Header.Get("ETag") != "" {
		t.Errorf("HEAD kept upstream Content-Length/ETag: %v", hr.Header)
	}
	// A client without gzip gets the same document.
	plain := h.do(t, http.MethodGet, "/some/spa/route", nil, nil)
	if plain.body != r.body {
		t.Error("identity and gzip clients got different documents")
	}
}

func TestUnmodifiedConditionalStillWorks(t *testing.T) {
	h := newHarness(t, true)
	r := h.do(t, http.MethodGet, "/assets/index.js", nil, map[string]string{"If-None-Match": `"js-1"`})
	if r.StatusCode != http.StatusNotModified {
		t.Fatalf("status %d, want 304", r.StatusCode)
	}
	r = h.do(t, http.MethodGet, "/assets/index.js", nil, map[string]string{"Accept-Encoding": "gzip"})
	if r.StatusCode != http.StatusOK || r.Header.Get("ETag") != `"js-1"` {
		t.Fatalf("asset changed: %d %v", r.StatusCode, r.Header)
	}
}

func TestRobots(t *testing.T) {
	h := newHarness(t, true)
	r := h.do(t, http.MethodGet, "/robots.txt", nil, nil)
	want := "# robots\n\nUser-agent: *\nAllow: /\nAllow: /products\n\n# hidden\nDisallow: /admin/\nDisallow: /backup.zip\n\nSitemap: " + h.srv.URL + "/sitemap.xml\n"
	if r.body != want {
		t.Fatalf("robots.txt:\n%s\nwant\n%s", r.body, want)
	}
}

func TestRobotsWithoutStarGroup(t *testing.T) {
	got := string(injectRobots([]byte("User-agent: Googlebot\nDisallow: /x\n"), []string{"/a"}))
	want := "User-agent: Googlebot\nDisallow: /x\n\nUser-agent: *\nDisallow: /a\n"
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestOpenAPIMerge(t *testing.T) {
	h := newHarness(t, true)
	r := h.do(t, http.MethodGet, "/openapi.json", nil, nil)
	if !strings.HasPrefix(r.body, `{"openapi":"3.1.0","info":{"title":"Duck","version":"1"},"paths":{"/api/v1/products/":{"get":{"summary":"List"}}`) {
		t.Fatalf("key order or bytes changed: %s", r.body)
	}
	var spec struct {
		Paths      map[string]map[string]map[string]any
		Components struct{ Schemas map[string]map[string]any }
	}
	if err := json.Unmarshal([]byte(r.body), &spec); err != nil {
		t.Fatal(err)
	}
	if spec.Paths["/api/v1/internal/debug"]["get"]["summary"] != "Debug" {
		t.Error("decoy path not merged")
	}
	if spec.Paths["/api/v1/products/"]["get"]["summary"] != "List" {
		t.Error("existing path overwritten")
	}
	if spec.Components.Schemas["DebugInfo"] == nil || spec.Components.Schemas["Product"]["type"] != "object" {
		t.Errorf("schemas: %v", spec.Components.Schemas)
	}
	if cl, _ := strconv.Atoi(r.Header.Get("Content-Length")); cl != len(r.body) {
		t.Errorf("Content-Length %d, body %d", cl, len(r.body))
	}
}

func TestLocationCookieAndForwarding(t *testing.T) {
	h := newHarness(t, true)
	r := h.do(t, http.MethodGet, "/api/v1/products", nil, map[string]string{
		"X-Forwarded-Proto": "https",
		"X-Forwarded-Host":  "duck.trycloudflare.com",
		"X-Forwarded-For":   "203.0.113.7",
	})
	if got := r.Header.Get("Location"); got != "https://duck.trycloudflare.com/api/v1/products/" {
		t.Errorf("Location %q", got)
	}
	up := h.up.last()
	if up.Host != h.up.url().Host {
		t.Errorf("upstream Host %q", up.Host)
	}
	if got := up.Header.Get("X-Forwarded-For"); !strings.HasPrefix(got, "203.0.113.7, ") {
		t.Errorf("X-Forwarded-For %q", got)
	}
	if up.Header.Get("X-Forwarded-Host") != "duck.trycloudflare.com" || up.Header.Get("X-Forwarded-Proto") != "https" {
		t.Errorf("forwarded headers %v", up.Header)
	}

	r = h.do(t, http.MethodGet, "/api/v1/products/?page=2", nil, nil)
	cookies := r.Header.Values("Set-Cookie")
	if len(cookies) != 2 || cookies[0] != "sid=1; Path=/; HttpOnly" || cookies[1] != "theme=dark; Domain=example.org" {
		t.Errorf("Set-Cookie %q", cookies)
	}
	if h.up.last().URL.RawQuery != "page=2" {
		t.Error("query not forwarded")
	}
	// API bodies are never rewritten, even when they mention the upstream.
	if !strings.Contains(r.body, h.up.URL+"/static/duck.png") {
		t.Errorf("API body rewritten: %s", r.body)
	}
}

func TestPostBodyPreserved(t *testing.T) {
	h := newHarness(t, true)
	r := h.do(t, http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"username":"u","password":"p"}`), map[string]string{"Content-Type": "application/json"})
	if r.body != `{"username":"u","password":"p"}` {
		t.Fatalf("body %q", r.body)
	}
}

func TestLog(t *testing.T) {
	h := newHarness(t, true)
	big := strings.Repeat("A", 2000)
	creds := map[string]string{"Authorization": "Bearer tok", "Cookie": "sid=1"}
	h.do(t, http.MethodPost, "/api/v1/internal/debug?x=1", strings.NewReader(big), map[string]string{
		"CF-Connecting-IP": "198.51.100.1", "X-Forwarded-For": "203.0.113.9", "User-Agent": "agent/1",
		"Authorization": "Bearer tok", "Cookie": "sid=1",
	})
	h.waitForRecords(t, 1)
	h.do(t, http.MethodGet, "/", nil, map[string]string{"X-Forwarded-For": "203.0.113.9, 10.0.0.1",
		"Authorization": "Bearer tok", "Cookie": "sid=1"})
	h.waitForRecords(t, 2)
	h.do(t, http.MethodGet, "/api/v1/products/", nil, creds)
	recs := h.recordsN(t, 3)
	d, l, r := recs[0], recs[1], recs[2]
	if d["class"] != "decoy" || d["kind"] != "debug" || d["ip"] != "198.51.100.1" || d["status"] != float64(418) ||
		d["method"] != "POST" || d["path"] != "/api/v1/internal/debug" || d["query"] != "x=1" || d["ua"] != "agent/1" ||
		d["listener"] != "protected" || d["body"] != big[:1024] || d["bytes"] != float64(len(`{"decoy":true}`)) ||
		d["authorization"] != "Bearer tok" || d["cookie"] != "sid=1" {
		t.Errorf("decoy record %v", d)
	}
	for _, rec := range []map[string]any{l, r} {
		for _, k := range []string{"authorization", "cookie", "body"} {
			if _, ok := rec[k]; ok {
				t.Errorf("credential %s logged for a %s request", k, rec["class"])
			}
		}
	}
	if l["class"] != "lure" || l["ip"] != "203.0.113.9" || l["status"] != float64(200) || l["kind"] != nil || l["body"] != nil {
		t.Errorf("lure record %v", l)
	}
	if r["class"] != "real" || r["ip"] != "127.0.0.1" {
		t.Errorf("real record %v", r)
	}
	for _, k := range []string{"ts", "ms", "bytes"} {
		if _, ok := r[k]; !ok {
			t.Errorf("missing %s", k)
		}
	}
}

func TestLogNeverBlocks(t *testing.T) {
	l := NewLog(blockingWriter{})
	for range 10000 {
		l.add(Record{Path: "/"})
	}
	if l.dropped.Load() == 0 {
		t.Fatal("expected drops with a stuck sink")
	}
}

func TestLogTap(t *testing.T) {
	var got []Record
	var sink syncBuffer
	l := NewLog(&sink, func(r Record) { got = append(got, r) })
	l.add(Record{Path: "/a"})
	l.add(Record{Path: "/b"})
	l.Close()
	if len(got) != 2 || got[0].Path != "/a" || got[1].Path != "/b" || strings.Count(sink.b.String(), "\n") != 2 {
		t.Fatalf("tap got %v, sink %q", got, sink.b.String())
	}
}

type blockingWriter struct{}

func (blockingWriter) Write([]byte) (int, error) { select {} }

// TestServerRenderedUpstream covers a site like ginandjuice.shop: no OpenAPI
// document, no robots.txt, session cookies and real 404 pages that differ on
// every request.
func TestServerRenderedUpstream(t *testing.T) {
	var n atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		switch r.URL.Path {
		case "/":
			w.Header().Add("Set-Cookie", "session=abc; Path=/; HttpOnly")
			io.WriteString(w, `<html><head><title>Shop</title></head><body><a href="/products">Products</a></body></html>`)
		case "/products":
			io.WriteString(w, `<html><head></head><body>catalog</body></html>`)
		case "/login":
			b, _ := io.ReadAll(r.Body)
			w.Header().Add("Set-Cookie", "session=def; Path=/")
			w.Write(b)
		default:
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, "<html><body>Not Found "+strconv.Itoa(int(n.Add(1)))+"</body></html>")
		}
	}))
	t.Cleanup(up.Close)
	u, _ := url.Parse(up.URL)
	spec, err := LoadSpec(context.Background(), u, "")
	if err != nil || len(spec["paths"].(map[string]any)) != 0 {
		t.Fatalf("missing upstream spec: %v %v", spec, err)
	}
	if _, err := LoadSpec(context.Background(), u, "/no/such/spec.json"); err == nil {
		t.Fatal("unreadable -spec must stay an error")
	}
	h := &harness{decoys: &fakeDecoys{}, sink: &syncBuffer{}}
	h.log = NewLog(h.sink)
	p, err := New(context.Background(), Config{Name: "protected", Upstream: u, Spec: spec, Decoys: h.decoys, Log: h.log})
	if err != nil {
		t.Fatal(err)
	}
	h.srv = httptest.NewServer(p)
	t.Cleanup(h.srv.Close)

	if r := h.do(t, http.MethodGet, "/backup.zip", nil, nil); r.StatusCode != http.StatusTeapot {
		t.Errorf("decoy behind a real 404: %d", r.StatusCode)
	}
	h.waitForRecords(t, 1)
	if r := h.do(t, http.MethodGet, "/products", nil, nil); r.StatusCode != http.StatusOK || !strings.Contains(r.body, "catalog") || !strings.Contains(r.body, `src="/lure.js"`) {
		t.Errorf("linked page: %d %s", r.StatusCode, r.body)
	}
	h.waitForRecords(t, 2)
	if r := h.do(t, http.MethodGet, "/", nil, nil); r.Header.Get("Set-Cookie") != "session=abc; Path=/; HttpOnly" || !strings.Contains(r.body, `<a href="/backup.zip"`) {
		t.Errorf("home: %v %s", r.Header, r.body)
	}
	h.waitForRecords(t, 3)
	if r := h.do(t, http.MethodPost, "/login", strings.NewReader("user=a&csrf=x"), nil); r.body != "user=a&csrf=x" || r.Header.Get("Set-Cookie") != "session=def; Path=/" {
		t.Errorf("form post: %s %v", r.body, r.Header)
	}
	h.waitForRecords(t, 4)
	r := h.do(t, http.MethodGet, "/robots.txt", nil, nil)
	if want := "User-agent: *\nDisallow: /backup.zip\nDisallow: /admin/\n"; r.StatusCode != http.StatusOK || r.body != want {
		t.Errorf("synthesized robots.txt: %d %q", r.StatusCode, r.body)
	}
	last := h.recordsN(t, 5)
	if rec := last[len(last)-1]; rec["class"] != "lure" || rec["kind"] != "robots" {
		t.Errorf("robots log record: %v", rec)
	}
}

// newMazeHarness is newHarness with decoys and a maze app under /partners.
func newMazeHarness(t *testing.T, maze string) *harness {
	h := &harness{up: newShopUpstream(t), decoys: &fakeDecoys{}, sink: &syncBuffer{}}
	h.log = NewLog(h.sink)
	m, _ := url.Parse(maze)
	p, err := New(context.Background(), Config{Name: "protected", Upstream: h.up.url(), Spec: h.up.spec(t), Decoys: h.decoys, Log: h.log, Maze: m, MazePrefix: "/partners/"})
	if err != nil {
		t.Fatal(err)
	}
	h.srv = httptest.NewServer(p)
	t.Cleanup(h.srv.Close)
	return h
}

func TestMaze(t *testing.T) {
	var got *http.Request
	var body string
	maze := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Clone(context.Background())
		b, _ := io.ReadAll(r.Body)
		body = string(b)
		if r.URL.Path == "/partners/login" {
			w.Header().Set("Location", "http://"+mazeHost(r)+"/partners/dashboard")
			w.WriteHeader(http.StatusFound)
			return
		}
		io.WriteString(w, `<a href="/partners/docs">maze</a>`)
	}))
	defer maze.Close()
	h := newMazeHarness(t, maze.URL)
	pub := h.srv.URL

	r := h.do(t, http.MethodGet, "/partners/credentials/?page=2", nil, map[string]string{"CF-Connecting-IP": "203.0.113.9"})
	if r.StatusCode != http.StatusOK || !strings.Contains(r.body, "maze") {
		t.Fatalf("maze page: %d %q", r.StatusCode, r.body)
	}
	if got.URL.Path != "/partners/credentials/" || got.URL.RawQuery != "page=2" || got.Header.Get("X-Forwarded-For") != "203.0.113.9" || "http://"+got.Host != pub {
		t.Fatalf("maze saw %s %s?%s XFF=%q", got.Host, got.URL.Path, got.URL.RawQuery, got.Header.Get("X-Forwarded-For"))
	}
	h.waitForRecords(t, 1)
	r = h.do(t, http.MethodPost, "/partners/login", strings.NewReader("email=a&password=b"), nil)
	if body != "email=a&password=b" || r.Header.Get("Location") != pub+"/partners/dashboard" {
		t.Fatalf("login: body %q, Location %q", body, r.Header.Get("Location"))
	}

	h.waitForRecords(t, 2)
	if r := h.do(t, http.MethodGet, "/robots.txt", nil, nil); !strings.Contains(r.body, "Disallow: /partners/credentials/") {
		t.Fatalf("robots.txt lacks the maze entrance:\n%s", r.body)
	}
	h.waitForRecords(t, 3)
	if r := h.do(t, http.MethodGet, "/", nil, nil); !strings.Contains(r.body, "vault: /partners/credentials/") {
		t.Fatalf("home page lacks the maze entrance:\n%s", r.body)
	}
	recs := h.recordsN(t, 4)
	if recs[0]["class"] != "decoy" || recs[0]["kind"] != "maze" || recs[1]["body"] != "email=a&password=b" {
		t.Fatalf("log: %v", recs[:2])
	}
}

func mazeHost(r *http.Request) string {
	return r.Context().Value(http.LocalAddrContextKey).(net.Addr).String()
}

func TestMazeBaselineAndDown(t *testing.T) {
	down := httptest.NewServer(http.NotFoundHandler())
	down.Close()
	for _, c := range []struct {
		name string
		h    *harness
	}{{"baseline", newHarness(t, false)}, {"maze down", newMazeHarness(t, down.URL)}} {
		r := c.h.do(t, http.MethodGet, "/partners/credentials/", nil, nil)
		if r.StatusCode != http.StatusOK || !strings.Contains(r.body, `<div id="root">`) {
			t.Fatalf("%s: want the upstream SPA, got %d %q", c.name, r.StatusCode, r.body)
		}
		if rec := c.h.recordsN(t, 1)[0]; rec["class"] == "decoy" {
			t.Fatalf("%s: logged %v", c.name, rec)
		}
	}
}
