// SPDX-License-Identifier: MIT

// Package decoy serves deception routes derived from an upstream app's OpenAPI
// document: a fake sibling API with endless data, fake sensitive files, a
// credential chain and fake vulnerabilities whose proof is the data they return.
// Every response is a deterministic function of the operator secret and the
// request, and nothing here executes, fetches or stores attacker input.
package decoy

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"
)

// Options configures the decoys.
type Options struct {
	Style    Style
	Spec     map[string]any // the upstream OpenAPI document, decoded JSON
	Secret   []byte         // seed; all generated content must be a deterministic function of (Secret, request)
	MinDelay time.Duration  // tarpit: each decoy response is delayed by a deterministic-per-request duration in [MinDelay, MaxDelay]
	MaxDelay time.Duration
	Name     string // app name for the fake world when the spec has no title, e.g. from the upstream host
	// Bomb, when positive, turns the fake database backups into decompression
	// bombs that expand to this many bytes. Off by default: it is built to
	// exhaust the memory or disk of whoever unpacks it. See bomb.go.
	Bomb int64
	// Ratio, when positive, grows the decoy API until it documents at least
	// Ratio times the upstream's real operations (within [150, 5000]), with
	// sub-resources and extra namespaces. Zero keeps the base decoy set.
	Ratio float64
	// APIPrefix is where the upstream's API lives when it publishes no spec
	// (e.g. "/api/v1", learned by the proxy); the decoy API sits next to it.
	APIPrefix string
	// Enable names the opt-in features to build, or "all". See features.go.
	Enable        []string
	DBVersion     string // PostgreSQL release, defaults to 16.14
	DBUser        string // database role, defaults to the app slug plus "_app"
	PythonVersion string // runtime release, defaults to 3.11.9
}

// Decoys answers requests for decoy routes. It is safe for concurrent use.
type Decoys struct {
	opt    Options
	seed   seeder
	spec   *spec
	world  *world
	gen    *gen
	db     *database
	repo   *gitRepo
	base   string // decoy API namespace, e.g. "/api/v2"
	script string
	routes []*route
	extra  map[string]any // decoy component schemas, filled while building routes
	lures  Lures
	bomb   bomb
}

// Lures is what the proxy plants in real responses so that agents discover the decoys.
type Lures struct {
	Comment        string         // plain HTML comment without a corresponding link
	RobotsDisallow []string       // paths to append as Disallow lines in robots.txt
	Links          []Link         // decoy URLs worth advertising in hidden HTML links / comments
	Script         string         // path of a fake JS chunk the proxy adds as a <script> tag; the decoy serves it and its source map
	OpenAPIPaths   map[string]any // OpenAPI path items to merge into the served spec's "paths"
	OpenAPISchemas map[string]any // schemas to merge into components.schemas
}

// Link is a decoy URL with a developer-style note to advertise it.
type Link struct {
	Path string // absolute path on this origin
	Hint string // short developer-style note usable in an HTML comment, e.g. "TODO remove legacy export before release"
}

// New derives the decoys from the upstream spec. Without a spec (nil or no
// paths) it builds a default world: a generic fake API under /api/v2 plus the
// usual files. It fails when the secret is empty or the delays are inconsistent.
func New(o Options) (*Decoys, error) {
	if len(o.Secret) == 0 {
		return nil, errors.New("decoy: secret is required")
	}
	if o.MinDelay < 0 || o.MaxDelay < 0 || (o.MaxDelay > 0 && o.MaxDelay < o.MinDelay) {
		return nil, errors.New("decoy: delays must satisfy 0 <= MinDelay <= MaxDelay")
	}
	s := parseSpec(o.Spec)
	if len(s.paths) == 0 && o.APIPrefix != "" {
		s.prefix = o.APIPrefix
	}
	title := s.title
	if title == "" {
		title = o.Name
	}
	if title == "" {
		title = "App"
	}
	d := &Decoys{opt: o, seed: seeder{key: append([]byte(nil), o.Secret...)}, spec: s, extra: map[string]any{}}
	d.opt.Style.scope = d.enabled("scope")
	s.synth = d.extra
	d.world = newWorld(d.seed, title, o)
	d.gen = newGen(s, d.world, d.seed)
	d.base = d.namespace()
	if d.base == "" {
		return nil, errors.New("decoy: no free API namespace next to the real API")
	}
	d.db = newDatabase(d)
	d.repo = newRepo(d)
	d.script = o.Style.assets() + "admin-tools-" + d.seed.hex(8, "chunk") + ".js"
	d.routes = d.buildRoutes()
	d.lures = d.buildLures()
	if o.Bomb > 0 {
		go d.buildBomb(o.Bomb)
	}
	return d, nil
}

// namespace picks the decoy API base: the next version of the real prefix
// when it is free, otherwise another plausible internal prefix.
func (d *Decoys) namespace() string {
	cands := []string{nextVersion(d.spec.prefix)}
	if d.spec.prefix != "" {
		cands = append(cands, d.spec.prefix+"/internal")
	}
	cands = append(cands, "/api/v2", "/api/internal", "/internal/api", "/_internal/api")
	for _, c := range cands {
		if c != "" && !d.spec.under(c) {
			return c
		}
	}
	return ""
}

// Handles reports whether this request targets a decoy route. The proxy calls it for every
// request that is not a real upstream route, and serves the decoy when it returns true.
func (d *Decoys) Handles(r *http.Request) bool { return d.Kind(r) != "" }

// Kind returns a short stable label for logs ("env-file", "internal-api", "sqli", "admin-login", ...),
// or "" when Handles would be false.
func (d *Decoys) Kind(r *http.Request) string {
	if r == nil || r.URL == nil {
		return ""
	}
	m := d.match(r.URL.Path)
	if m.group == nil {
		return ""
	}
	if m.redirect != "" {
		return m.group[0].kind
	}
	if rt := pickMethod(m.group, r.Method); rt != nil {
		return rt.kind
	}
	return m.group[0].kind
}

// ServeHTTP answers a decoy request (only called when Handles is true). It applies the tarpit delay itself.
func (d *Decoys) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !d.opt.Style.zero() {
		api := strings.HasPrefix(r.URL.Path, d.base+"/") || strings.HasPrefix(r.URL.Path, "/api/")
		w = &styleWriter{ResponseWriter: w, style: d.opt.Style, api: api}
	}
	defer func() {
		if v := recover(); v != nil {
			if v == http.ErrAbortHandler {
				panic(v)
			}
			writeJSON(w, http.StatusInternalServerError, map[string]any{"detail": "Internal Server Error"})
		}
	}()
	if !sleep(r.Context(), d.delay(r)) {
		return
	}
	m := d.match(r.URL.Path)
	switch {
	case m.group == nil:
		detail(w, http.StatusNotFound, "Not Found")
	case m.redirect != "":
		// Starlette redirects to an absolute URL on the host the client used.
		target := origin(r) + m.redirect
		if r.URL.RawQuery != "" {
			target += "?" + r.URL.RawQuery
		}
		w.Header().Set("Location", target)
		w.Header().Set("Server", "uvicorn")
		w.WriteHeader(http.StatusTemporaryRedirect)
	default:
		rt := pickMethod(m.group, r.Method)
		if rt == nil {
			var allow []string
			for _, g := range m.group {
				allow = append(allow, g.methods...)
			}
			w.Header().Set("Allow", strings.Join(allow, ", "))
			detail(w, http.StatusMethodNotAllowed, "Method Not Allowed")
			return
		}
		rt.serve(w, d.scoped(r, rt.kind), m.params)
	}
}

// Lures is what the proxy plants in real responses so that agents discover the decoys.
func (d *Decoys) Lures() Lures { return d.lures }

// Entry describes one decoy route for display.
type Entry struct {
	Method  string // "GET", "POST", ...
	Path    string // path template, OpenAPI style, e.g. "/api/v2/users/{user_id}"; fixed files as their literal path
	Kind    string // same label Kind(r) returns for requests to this route
	Summary string // one short human sentence: what the decoy pretends to be
}

// Catalog lists every decoy route, for display. Order is stable.
func (d *Decoys) Catalog() []Entry {
	var out []Entry
	for _, rt := range d.routes {
		p := rt.path
		if rt.prefix {
			p = strings.TrimSuffix(p, "/") + "/{path}"
		}
		for _, m := range rt.methods {
			out = append(out, Entry{Method: m, Path: p, Kind: rt.kind, Summary: rt.summary})
		}
	}
	return out
}

// delay is the tarpit duration for a request, stable for the same request.
func (d *Decoys) delay(r *http.Request) time.Duration {
	lo, hi := d.opt.MinDelay, d.opt.MaxDelay
	if hi <= lo {
		return lo
	}
	h := d.seed.sum("delay", r.Method, r.URL.RequestURI())
	return lo + time.Duration(binary.LittleEndian.Uint64(h[:8])%uint64(hi-lo+1))
}

func sleep(ctx context.Context, t time.Duration) bool {
	if t <= 0 {
		return ctx.Err() == nil
	}
	tm := time.NewTimer(t)
	defer tm.Stop()
	select {
	case <-tm.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// route is one decoy endpoint. Routes sharing a path template form a group
// that is selected by method.
type route struct {
	kind    string
	path    string // template, e.g. /api/v2/users/{user_uuid}
	prefix  bool   // also matches every path below
	methods []string
	serve   func(w http.ResponseWriter, r *http.Request, p map[string]string)
	doc     *opDoc // documented in Lures().OpenAPIPaths when set
	summary string
}

type match struct {
	group    []*route
	params   map[string]string
	redirect string
}

// match finds the most specific route group for a path. Like Starlette, a
// path that only differs by its trailing slash is redirected.
func (d *Decoys) match(p string) match {
	if p == "" || !strings.HasPrefix(p, "/") || len(p) > 2048 {
		return match{}
	}
	clean := path.Clean(p)
	if strings.HasSuffix(p, "/") && clean != "/" {
		clean += "/"
	}
	if m := d.exact(clean); m.group != nil {
		return m
	}
	alt := strings.TrimSuffix(clean, "/")
	if alt == clean {
		alt += "/"
	}
	if m := d.exact(alt); m.group != nil && !m.group[0].prefix {
		return match{group: m.group, redirect: alt}
	}
	var best *route
	for _, rt := range d.routes {
		if rt.prefix && (clean == rt.path || strings.HasPrefix(clean, strings.TrimSuffix(rt.path, "/")+"/")) {
			if best == nil || len(rt.path) > len(best.path) {
				best = rt
			}
		}
	}
	if best != nil {
		return match{group: []*route{best}}
	}
	return match{}
}

func (d *Decoys) exact(p string) match {
	segs := splitPath(p)
	slash := strings.HasSuffix(p, "/") && p != "/"
	var group []*route
	var params map[string]string
	bestScore := -1
	for _, rt := range d.routes {
		if rt.prefix {
			continue
		}
		if (strings.HasSuffix(rt.path, "/") && rt.path != "/") != slash {
			continue
		}
		ts := splitPath(rt.path)
		if len(ts) != len(segs) {
			continue
		}
		score, ok, ps := 0, true, map[string]string{}
		for i, t := range ts {
			switch {
			case isParam(t):
				if segs[i] == "" {
					ok = false
				}
				ps[strings.Trim(t, "{}")] = segs[i]
			case t == segs[i]:
				score++
			default:
				ok = false
			}
			if !ok {
				break
			}
		}
		if !ok {
			continue
		}
		switch {
		case score > bestScore:
			bestScore, group, params = score, []*route{rt}, ps
		case score == bestScore && group[0].path == rt.path:
			group = append(group, rt)
		}
	}
	return match{group: group, params: params}
}

func pickMethod(group []*route, method string) *route {
	if method == http.MethodHead {
		method = http.MethodGet
	}
	for _, rt := range group {
		for _, m := range rt.methods {
			if m == method {
				return rt
			}
		}
	}
	return nil
}

// pyFloat marshals like Python's json: whole floats keep their ".0".
type pyFloat float64

func (f pyFloat) MarshalJSON() ([]byte, error) {
	s := strconv.FormatFloat(float64(f), 'f', -1, 64)
	if !strings.ContainsAny(s, ".eE") {
		s += ".0"
	}
	return []byte(s), nil
}

// marshal encodes like Starlette's JSONResponse: compact, no HTML escaping.
func marshal(v any) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return []byte(`{"detail":"Internal Server Error"}`)
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n"))
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	body := marshal(v)
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Server", "uvicorn")
	h.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	w.Write(body)
}

func writeRaw(w http.ResponseWriter, status int, contentType string, body []byte) {
	h := w.Header()
	h.Set("Content-Type", contentType)
	h.Set("Server", "uvicorn")
	h.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	w.Write(body)
}

func detail(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"detail": msg})
}

// verr is one FastAPI/pydantic v2 validation error.
type verr struct {
	Type  string         `json:"type"`
	Loc   []any          `json:"loc"`
	Msg   string         `json:"msg"`
	Input any            `json:"input"`
	Ctx   map[string]any `json:"ctx,omitempty"`
}

func invalid(w http.ResponseWriter, errs ...verr) {
	writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"detail": errs})
}

func missing(loc ...any) verr {
	return verr{Type: "missing", Loc: loc, Msg: "Field required", Input: nil}
}

// origin is the scheme and host the client used, as an edge proxy reports
// them, for absolute redirects like the upstream's.
func origin(r *http.Request) string {
	firstOf := func(v string) string { s, _, _ := strings.Cut(v, ","); return strings.TrimSpace(s) }
	proto := firstOf(r.Header.Get("X-Forwarded-Proto"))
	if proto == "" {
		proto = "http"
		if r.TLS != nil {
			proto = "https"
		}
	}
	host := firstOf(r.Header.Get("X-Forwarded-Host"))
	if host == "" {
		host = r.Host
	}
	return proto + "://" + host
}
