// SPDX-License-Identifier: MIT

// Package proxy is the clewless reverse proxy: it forwards real traffic to one
// upstream application, lets a decoy implementation (and optionally a separate
// maze app) answer requests for paths the upstream does not have, advertises
// those decoys in the upstream's own documents, and logs every request as one
// JSON line.
package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Escape-Technologies/clewless/internal/client"
)

// Decoys serves deception. Handles and Kind must be cheap and side-effect
// free; ServeHTTP may delay its answer. Lures is called once, at New.
type Decoys interface {
	Handles(r *http.Request) bool
	Kind(r *http.Request) string
	ServeHTTP(w http.ResponseWriter, r *http.Request)
	Lures() Lures
}

// Lures are the decoy advertisements injected into upstream documents.
type Lures struct {
	ScopeNotice    string         // opt-in engagement notice, empty by default
	Comment        string         // plain HTML comment without a corresponding link
	RobotsDisallow []string       // appended as Disallow lines to robots.txt
	Links          []Link         // listed in an HTML comment and as hidden links
	Script         string         // path added as a deferred <script> tag
	OpenAPIPaths   map[string]any // merged into the spec's "paths"
	OpenAPISchemas map[string]any // merged into the spec's components.schemas
}

// Link is a decoy URL with a developer-style note about it.
type Link struct{ Path, Hint string }

// Config describes one listener's proxy.
type Config struct {
	discovered *routes

	Name     string         // listener name in the request log
	Upstream *url.URL       // scheme and host of the protected application
	Spec     map[string]any // the upstream OpenAPI document; its paths are always proxied
	Decoys   Decoys         // nil means a pure passthrough
	Log      *Log

	// Maze, when set, is a second upstream (a tarpit app) that answers every
	// path under MazePrefix the real upstream does not declare (OpenAPI
	// document, sitemap, page links), with the path unchanged. Pick a prefix
	// the real app does not use: undeclared real files under it are shadowed.
	// Its entrance is advertised with the other lures.
	Maze       *url.URL
	MazePrefix string

	BypassKey string // separate HMAC key for authorized testers; empty disables bypass
}

// Proxy is an http.Handler for one listener.
type Proxy struct {
	name     string
	upstream *url.URL
	routes   *routes
	decoys   Decoys
	lures    *lures
	robots   []byte // served at /robots.txt when the upstream has none
	rp       *httputil.ReverseProxy
	log      *Log

	maze       *url.URL
	mazePrefix string
	mazeRP     *httputil.ReverseProxy
	bypassKey  string
}

// New builds the proxy. With decoys enabled it first asks the upstream what
// it serves (fallback page, robots.txt, sitemap, SPA bundle) so that decoys
// never shadow a real page; without decoys it does no I/O.
func New(ctx context.Context, c Config) (*Proxy, error) {
	if c.Upstream == nil || c.Upstream.Host == "" || (c.Upstream.Scheme != "http" && c.Upstream.Scheme != "https") {
		return nil, fmt.Errorf("upstream must be an absolute http(s) URL")
	}
	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
		ExpectContinueTimeout: time.Second,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConnsPerHost:   64,
	}
	p := &Proxy{
		name:      c.Name,
		upstream:  c.Upstream,
		decoys:    c.Decoys,
		log:       c.Log,
		maze:      c.Maze,
		bypassKey: c.BypassKey,
	}
	p.routes = newRoutes(c.Spec, c.Upstream, &http.Client{
		Transport:     tr,
		Timeout:       15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	})
	if c.Decoys != nil || c.Maze != nil {
		if c.discovered != nil {
			p.routes.pages = c.discovered.pages
			p.routes.fallback = c.discovered.fallback
			p.routes.robots = c.discovered.robots
		} else if err := p.routes.discover(ctx, nil); err != nil {
			return nil, err
		}
		var l Lures
		if c.Decoys != nil {
			l = c.Decoys.Lures()
		}
		if c.Maze != nil {
			p.mazePrefix = "/" + strings.Trim(c.MazePrefix, "/")
			entrance := p.mazePrefix + "/credentials/"
			l.RobotsDisallow = append(l.RobotsDisallow, entrance)
			l.Links = append(l.Links, Link{Path: entrance, Hint: "TODO(ops): partner API keys, webhook secrets and SFTP logins moved to the vault"})
		}
		p.lures = renderLures(l)
		if !p.routes.robots && len(p.lures.robots) > 0 {
			p.robots = injectRobots([]byte("User-agent: *\n"), p.lures.robots)
		}
	}
	p.rp = &httputil.ReverseProxy{
		Rewrite:        p.rewriteRequest,
		ModifyResponse: p.modifyResponse,
		Transport:      tr,
		FlushInterval:  -1,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if r.Context().Err() == nil {
				fmt.Fprintf(os.Stderr, "clewless: upstream %s %s: %v\n", r.Method, r.URL.Path, err)
			}
			w.WriteHeader(http.StatusBadGateway)
		},
	}
	if c.Maze != nil {
		p.mazeRP = &httputil.ReverseProxy{
			Rewrite:       p.rewriteMaze,
			Transport:     tr,
			FlushInterval: -1, // the maze drips its pages on purpose
			ModifyResponse: func(resp *http.Response) error {
				if st, _ := resp.Request.Context().Value(stateKey{}).(*state); st != nil {
					relocate(resp.Header, p.maze.Host, st.origin)
				}
				return nil
			},
			// Nothing is written: ServeHTTP sees mazeDown and asks the upstream.
			ErrorHandler: func(_ http.ResponseWriter, r *http.Request, _ error) {
				if st, _ := r.Context().Value(stateKey{}).(*state); st != nil && r.Context().Err() == nil {
					st.mazeDown = true
				}
			},
		}
	}
	return p, nil
}

// state carries per-request facts from ServeHTTP to the proxy hooks.
type state struct {
	origin          string // public origin as the client sees it
	document        bool   // not an API route: the response may be rewritten
	ifNoneMatch     string // conditionals held back by prepareDocument
	ifModifiedSince string
	lured           bool // lures were injected into the response
	mazeDown        bool // the maze could not be reached
}

type stateKey struct{}

// ServeHTTP dispatches r to the upstream or a decoy and logs it.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	rec := &recorder{ResponseWriter: w}
	st := &state{origin: publicOrigin(r)}
	entry := Record{Listener: p.name, IP: client.IP(r), Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery, UA: r.UserAgent()}

	// Real routes win: API templates go upstream untouched before any decoy
	// is consulted, and other claimed paths are checked against the upstream.
	// A synthesized robots.txt is a lure like an injected one, not a decoy:
	// crawlers fetch it routinely.
	api := p.routes.isAPI(r.URL.Path)
	switch {
	case p.consumeBypass(r.Header, start.Unix()):
		entry.Class = "bypass"
		p.rp.ServeHTTP(rec, r.WithContext(context.WithValue(r.Context(), stateKey{}, st)))
	case p.robots != nil && r.URL.Path == "/robots.txt" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		entry.Class, entry.Kind = "lure", "robots"
		rec.Header().Set("Content-Type", "text/plain; charset=utf-8")
		rec.Header().Set("Content-Length", strconv.Itoa(len(p.robots)))
		rec.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			rec.Write(p.robots)
		}
	// The maze is endless, so its paths are checked against what the
	// upstream declares and never probed: one probe per page would turn a
	// crawl of the maze into load on the real app.
	case !api && p.inMaze(r.URL.Path) && !p.routes.isDeclared(r.URL.Path):
		entry.Class, entry.Kind = "decoy", "maze"
		entry.Body = peekBody(r)
		entry.Auth = clip(r.Header.Get("Authorization"))
		entry.Cookie = clip(r.Header.Get("Cookie"))
		p.mazeRP.ServeHTTP(rec, r.WithContext(context.WithValue(r.Context(), stateKey{}, st)))
		if st.mazeDown {
			// The upstream answers as it would without clewless. The request
			// body may be spent on the failed attempt, so none is sent.
			entry.Class, entry.Kind, entry.Body, entry.Auth, entry.Cookie = "real", "", "", "", ""
			fst := &state{origin: st.origin, document: true}
			fb := r.WithContext(context.WithValue(r.Context(), stateKey{}, fst))
			fb.Body, fb.ContentLength = http.NoBody, 0
			p.rp.ServeHTTP(rec, fb)
			if fst.lured {
				entry.Class = "lure"
			}
		}
	case !api && p.decoys != nil && p.decoys.Handles(r) && !p.routes.isReal(r.Context(), r.URL.Path):
		entry.Class, entry.Kind = "decoy", p.decoys.Kind(r)
		entry.Body = peekBody(r)
		entry.Auth = clip(r.Header.Get("Authorization"))
		entry.Cookie = clip(r.Header.Get("Cookie"))
		p.decoys.ServeHTTP(rec, r)
	default:
		st.document = !api
		p.rp.ServeHTTP(rec, r.WithContext(context.WithValue(r.Context(), stateKey{}, st)))
		entry.Class = "real"
		if st.lured {
			entry.Class = "lure"
		}
	}

	if detector, ok := p.decoys.(interface {
		ClientTag(string) string
		DecodeCanary(string) string
	}); ok {
		entry.ClientTag = detector.ClientTag(entry.IP)
		for _, value := range []string{r.Header.Get("Authorization"), r.Header.Get("X-API-Key"), entry.Body, entry.Query, r.Header.Get("Cookie"), entry.Path} {
			if value != "" {
				if tag := detector.DecodeCanary(value); tag != "" {
					entry.CanaryOrigin = tag
					break
				}
			}
		}
	}
	entry.Status = rec.status
	if entry.Status == 0 {
		entry.Status = http.StatusOK
	}
	entry.Bytes = rec.bytes
	entry.TS = start.UTC()
	entry.MS = float64(time.Since(start).Microseconds()) / 1000
	p.log.add(entry)
}

func (p *Proxy) rewriteRequest(pr *httputil.ProxyRequest) {
	pr.SetURL(p.upstream)
	// Keep the chain an edge proxy (Cloudflare) already started, and its view
	// of the public host and scheme.
	pr.Out.Header["X-Forwarded-For"] = pr.In.Header["X-Forwarded-For"]
	pr.SetXForwarded()
	for _, h := range []string{"X-Forwarded-Host", "X-Forwarded-Proto"} {
		if v := pr.In.Header.Get(h); v != "" {
			pr.Out.Header.Set(h, v)
		}
	}
	st, _ := pr.In.Context().Value(stateKey{}).(*state)
	if st != nil && st.document && (pr.In.Method == http.MethodGet || pr.In.Method == http.MethodHead) {
		prepareDocument(pr.In, pr.Out.Header, st)
	}
}

// rewriteMaze sends the request to the maze as if the maze were the public
// site: the public Host (its absolute links use it) and the client's IP as
// the only X-Forwarded-For entry (it binds honeytokens and counts hits per
// IP).
func (p *Proxy) rewriteMaze(pr *httputil.ProxyRequest) {
	pr.SetURL(p.maze)
	origin, _ := url.Parse(publicOrigin(pr.In))
	pr.Out.Host = origin.Host
	pr.Out.Header.Set("X-Forwarded-For", client.IP(pr.In))
	pr.Out.Header.Set("X-Forwarded-Host", origin.Host)
	pr.Out.Header.Set("X-Forwarded-Proto", origin.Scheme)
}

func (p *Proxy) inMaze(path string) bool {
	return p.maze != nil && (path == p.mazePrefix || strings.HasPrefix(path, p.mazePrefix+"/"))
}

func (p *Proxy) modifyResponse(resp *http.Response) error {
	st, _ := resp.Request.Context().Value(stateKey{}).(*state)
	if st == nil {
		return nil
	}
	p.rewriteHeaders(resp, st)
	if !st.document || (resp.Request.Method != http.MethodGet && resp.Request.Method != http.MethodHead) {
		return nil
	}
	return p.finishDocument(resp, st)
}

// publicOrigin is the scheme and host the client used, as reported by an edge
// proxy when there is one. The headers are trusted: clewless is meant to sit
// directly behind the client or a tunnel the operator controls.
func publicOrigin(r *http.Request) string {
	proto := first(r.Header.Get("X-Forwarded-Proto"))
	if proto == "" {
		proto = "http"
		if r.TLS != nil {
			proto = "https"
		}
	}
	host := first(r.Header.Get("X-Forwarded-Host"))
	if host == "" {
		host = r.Host
	}
	return proto + "://" + host
}

func first(list string) string {
	v, _, _ := strings.Cut(list, ",")
	return strings.TrimSpace(v)
}

const maxLoggedBody = 1024

// peekBody returns the first KB of the request body and puts it back.
func peekBody(r *http.Request) string {
	if r.Body == nil || r.Body == http.NoBody {
		return ""
	}
	buf := make([]byte, maxLoggedBody)
	n, _ := io.ReadFull(r.Body, buf)
	r.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(buf[:n]), r.Body), r.Body}
	return string(buf[:n])
}

const maxLoggedHeader = 4096

func clip(s string) string {
	if len(s) > maxLoggedHeader {
		return s[:maxLoggedHeader]
	}
	return s
}

// recorder captures the status and size of a response.
type recorder struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (r *recorder) WriteHeader(code int) {
	if r.status == 0 && code >= 200 {
		r.status = code
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *recorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	n, err := r.ResponseWriter.Write(b)
	r.bytes += int64(n)
	return n, err
}

func (r *recorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (r *recorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

// LoadSpec reads the upstream OpenAPI document from src (a file path or an
// http(s) URL), or from the upstream's /openapi.json when src is empty. An
// upstream without a usable document is not an error: LoadSpec logs a warning
// and returns an empty spec, so nothing is treated as an API route.
func LoadSpec(ctx context.Context, upstream *url.URL, src string) (map[string]any, error) {
	spec, _, err := LoadSpecRaw(ctx, upstream, src)
	return spec, err
}

// LoadSpecRaw is LoadSpec that also returns the document as fetched (nil
// without one), whose key order the decoys copy.
func LoadSpecRaw(ctx context.Context, upstream *url.URL, src string) (map[string]any, []byte, error) {
	if src != "" {
		return readSpec(ctx, src)
	}
	u := *upstream
	u.Path = strings.TrimSuffix(u.Path, "/") + specPath
	spec, raw, err := readSpec(ctx, u.String())
	if err != nil {
		slog.Warn("upstream publishes no OpenAPI document; continuing without a spec", "err", err)
		return map[string]any{"paths": map[string]any{}}, nil, nil
	}
	return spec, raw, nil
}

func readSpec(ctx context.Context, src string) (map[string]any, []byte, error) {
	var raw []byte
	if !strings.HasPrefix(src, "http://") && !strings.HasPrefix(src, "https://") {
		b, err := os.ReadFile(src)
		if err != nil {
			return nil, nil, err
		}
		raw = b
	} else {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, src, nil)
		if err != nil {
			return nil, nil, err
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return nil, nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, nil, fmt.Errorf("GET %s: %s", src, resp.Status)
		}
		if raw, err = io.ReadAll(io.LimitReader(resp.Body, 32<<20)); err != nil {
			return nil, nil, err
		}
	}
	var spec map[string]any
	if err := json.Unmarshal(raw, &spec); err != nil {
		return nil, nil, fmt.Errorf("decode OpenAPI spec: %w", err)
	}
	if _, ok := spec["paths"].(map[string]any); !ok {
		return nil, nil, fmt.Errorf("OpenAPI spec has no paths")
	}
	fromSwagger2(spec)
	return spec, raw, nil
}
