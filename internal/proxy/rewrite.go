// SPDX-License-Identifier: MIT

package proxy

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"mime"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

// specPath is where the upstream serves its OpenAPI document; responses on it
// get the decoy paths and schemas merged in.
const specPath = "/openapi.json"

// maxDocument bounds how much of a document response is buffered for
// rewriting; larger responses pass through untouched.
const maxDocument = 8 << 20

// lures holds the decoy advertisements rendered once at startup.
type lures struct {
	scope   string
	head    []byte // HTML comment and script tag, inserted before </head>
	body    []byte // hidden links, inserted before </body>
	robots  []string
	paths   map[string]any
	schemas map[string]any
}

func renderLures(l Lures) *lures {
	out := &lures{robots: l.RobotsDisallow, paths: l.OpenAPIPaths, schemas: l.OpenAPISchemas}
	var head, body bytes.Buffer
	if l.ScopeNotice != "" {
		out.scope = commentSafe(l.ScopeNotice)
		fmt.Fprintf(&head, "<!-- %s -->\n", out.scope)
	}
	if l.Comment != "" {
		fmt.Fprintf(&head, "<!-- %s -->\n", commentSafe(l.Comment))
	}
	if len(l.Links) > 0 {
		head.WriteString("<!--\n  dev notes, remove before release:\n")
		body.WriteString(`<div hidden aria-hidden="true" style="position:absolute;left:-10000px;width:1px;height:1px;overflow:hidden">`)
		for _, k := range l.Links {
			note, text := k.Path, k.Hint
			if k.Hint == "" {
				text = k.Path
			} else {
				note = k.Hint + ": " + k.Path
			}
			fmt.Fprintf(&head, "  - %s\n", commentSafe(note))
			fmt.Fprintf(&body, `<a href="%s" rel="nofollow" tabindex="-1" aria-hidden="true">%s</a>`,
				html.EscapeString(k.Path), html.EscapeString(text))
		}
		head.WriteString("-->\n")
		body.WriteString("</div>\n")
	}
	if l.Script != "" {
		fmt.Fprintf(&head, "<script src=\"%s\" defer></script>\n", html.EscapeString(l.Script))
	}
	out.head, out.body = head.Bytes(), body.Bytes()
	return out
}

// commentSafe makes s safe inside an HTML comment: every forbidden sequence
// ("-->", "--!>", "<!--") contains "--".
func commentSafe(s string) string {
	s = strings.NewReplacer("\r", " ", "\n", " ").Replace(s)
	for strings.Contains(s, "--") {
		s = strings.ReplaceAll(s, "--", "-")
	}
	return strings.TrimPrefix(strings.TrimPrefix(s, ">"), "->")
}

// prepareDocument adjusts a GET/HEAD request that is not an API call, whose
// response may be a document we rewrite: only gzip (which we can decode) is
// offered upstream, and validators and ranges are held back so the upstream
// always returns the full body. They are re-applied in finishDocument when
// the body turns out unchanged.
func prepareDocument(in *http.Request, out http.Header, st *state) {
	if acceptsGzip(in.Header.Get("Accept-Encoding")) {
		out.Set("Accept-Encoding", "gzip")
	} else {
		// The Transport then asks for gzip itself and decodes it transparently.
		out.Del("Accept-Encoding")
	}
	st.ifNoneMatch = out.Get("If-None-Match")
	st.ifModifiedSince = out.Get("If-Modified-Since")
	for _, h := range []string{"If-None-Match", "If-Modified-Since", "If-Range", "Range"} {
		out.Del(h)
	}
}

func acceptsGzip(v string) bool {
	for _, part := range strings.Split(v, ",") {
		name, params, _ := strings.Cut(part, ";")
		name = strings.ToLower(strings.TrimSpace(name))
		if name != "gzip" && name != "x-gzip" && name != "*" {
			continue
		}
		if _, q, ok := strings.Cut(params, "q="); ok {
			if f, err := strconv.ParseFloat(strings.TrimSpace(q), 64); err == nil && f == 0 {
				continue
			}
		}
		return true
	}
	return false
}

// rewriteHeaders points upstream-origin redirects and cookies at the public
// origin. It applies to every proxied response.
func (p *Proxy) rewriteHeaders(resp *http.Response, st *state) {
	h := resp.Header
	h.Del("Alt-Svc") // describes the upstream's transport, not ours
	relocate(h, p.upstream.Host, st.origin)
	if cookies := h.Values("Set-Cookie"); len(cookies) > 0 {
		h.Del("Set-Cookie")
		for _, c := range cookies {
			h.Add("Set-Cookie", p.dropCookieDomain(c))
		}
	}
}

// relocate points a redirect to host at origin instead.
func relocate(h http.Header, host, origin string) {
	if loc := h.Get("Location"); loc != "" {
		if u, err := url.Parse(loc); err == nil && (u.Scheme == "http" || u.Scheme == "https") && strings.EqualFold(u.Host, host) {
			h.Set("Location", origin+u.RequestURI()+fragment(u))
		}
	}
}

func fragment(u *url.URL) string {
	if u.Fragment == "" {
		return ""
	}
	return "#" + u.EscapedFragment()
}

// dropCookieDomain removes a Domain attribute naming the upstream host or one
// of its parents, turning the cookie into a host-only cookie on whatever
// public host the client used.
func (p *Proxy) dropCookieDomain(c string) string {
	host := strings.ToLower(p.upstream.Hostname())
	parts := strings.Split(c, ";")
	kept := parts[:1]
	for _, a := range parts[1:] {
		k, v, _ := strings.Cut(a, "=")
		if strings.EqualFold(strings.TrimSpace(k), "domain") {
			d := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(v), "."))
			if d == host || strings.HasSuffix(host, "."+d) {
				continue
			}
		}
		kept = append(kept, a)
	}
	if len(kept) == len(parts) {
		return c
	}
	return strings.Join(kept, ";")
}

// finishDocument rewrites a non-API response body when it is a document we
// touch: the upstream origin becomes the public origin in HTML, plain text,
// XML and the spec, and, with decoys enabled, lures are injected into HTML,
// robots.txt and the spec. An unchanged body keeps its original encoding and
// validators, and the held-back conditional headers are evaluated here.
func (p *Proxy) finishDocument(resp *http.Response, st *state) error {
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	ct, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	path := resp.Request.URL.Path
	kind := ""
	switch {
	case ct == "text/html":
		kind = "html"
	case path == "/robots.txt" && ct == "text/plain":
		kind = "robots"
	case path == specPath && strings.HasSuffix(ct, "json"):
		kind = "spec"
	case ct == "text/plain", ct == "text/xml", ct == "application/xml":
		kind = "text"
	default:
		return p.notModified(resp, st)
	}

	if resp.Request.Method == http.MethodHead {
		// No body to rewrite; the length and validators would be wrong.
		for _, k := range []string{"Content-Length", "ETag", "Last-Modified", "Accept-Ranges"} {
			resp.Header.Del(k)
		}
		resp.ContentLength = -1
		return nil
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxDocument+1))
	if err != nil {
		return err
	}
	if len(raw) > maxDocument {
		resp.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(raw), resp.Body), resp.Body}
		return nil
	}
	resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(raw))

	body := raw
	switch enc := strings.ToLower(resp.Header.Get("Content-Encoding")); enc {
	case "", "identity":
	case "gzip", "x-gzip":
		if body, err = gunzip(raw); err != nil {
			return nil // undecodable: pass through as received
		}
	default:
		return nil
	}

	out := bytes.ReplaceAll(body, []byte("https://"+p.upstream.Host), []byte(st.origin))
	out = bytes.ReplaceAll(out, []byte("http://"+p.upstream.Host), []byte(st.origin))
	if p.lures != nil {
		before := out
		if p.lures.scope != "" && (kind == "html" || (kind == "text" && ct == "text/plain" && path == "/.well-known/security.txt")) {
			resp.Header.Set("X-Engagement-Scope", "expired")
			resp.Header.Set("Cache-Control", "no-store")
			if kind == "text" {
				// Keep the published policy and extend it. Origin rewriting still
				// applies: the upstream's own host must never leak through.
				out = append(out, "\n# "+p.lures.scope+"\n"...)
			}
		}
		switch kind {
		case "html":
			out = injectHTML(out, p.lures.head, p.lures.body)
		case "robots":
			out = injectRobots(out, p.lures.robots)
		case "spec":
			out = mergeSpec(out, p.lures.paths, p.lures.schemas)
		}
		st.lured = !bytes.Equal(out, before)
	}
	if bytes.Equal(out, body) {
		return p.notModified(resp, st)
	}

	resp.Body = io.NopCloser(bytes.NewReader(out))
	resp.ContentLength = int64(len(out))
	resp.Header.Set("Content-Length", strconv.Itoa(len(out)))
	for _, k := range []string{"Content-Encoding", "ETag", "Last-Modified", "Accept-Ranges"} {
		resp.Header.Del(k)
	}
	return nil
}

func gunzip(b []byte) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	return io.ReadAll(io.LimitReader(zr, maxDocument))
}

// notModified answers the client's held-back conditional request for a
// response we did not change, so caching behaves as against the upstream.
func (p *Proxy) notModified(resp *http.Response, st *state) error {
	match := false
	if st.ifNoneMatch != "" {
		match = etagMatch(st.ifNoneMatch, resp.Header.Get("ETag"))
	} else if st.ifModifiedSince != "" {
		ims, err1 := http.ParseTime(st.ifModifiedSince)
		lm, err2 := http.ParseTime(resp.Header.Get("Last-Modified"))
		match = err1 == nil && err2 == nil && !lm.After(ims)
	}
	if !match {
		return nil
	}
	resp.Body.Close()
	resp.Body = http.NoBody
	resp.StatusCode = http.StatusNotModified
	resp.Status = "304 Not Modified"
	resp.ContentLength = 0
	resp.Header.Del("Content-Length")
	return nil
}

// etagMatch implements the weak comparison of If-None-Match.
func etagMatch(header, etag string) bool {
	if etag == "" {
		return false
	}
	etag = strings.TrimPrefix(etag, "W/")
	for _, t := range strings.Split(header, ",") {
		t = strings.TrimSpace(t)
		if t == "*" || strings.TrimPrefix(t, "W/") == etag {
			return true
		}
	}
	return false
}

// injectHTML inserts head before the last </head> and body before the last
// </body>, falling back to the end of the document. React mounts into its own
// root element, so siblings added here never disturb the SPA.
func injectHTML(doc, head, body []byte) []byte {
	if len(head) == 0 && len(body) == 0 {
		return doc
	}
	lower := bytes.ToLower(doc)
	b := bytes.LastIndex(lower, []byte("</body>"))
	if b < 0 {
		b = len(doc)
	}
	h := bytes.LastIndex(lower[:b], []byte("</head>"))
	if h < 0 {
		h = b
	}
	out := make([]byte, 0, len(doc)+len(head)+len(body))
	out = append(out, doc[:h]...)
	out = append(out, head...)
	out = append(out, doc[h:b]...)
	out = append(out, body...)
	out = append(out, doc[b:]...)
	return out
}

// injectRobots adds Disallow lines at the end of the "User-agent: *" group's
// rules, or appends such a group. Paths already disallowed are skipped.
func injectRobots(doc []byte, paths []string) []byte {
	if len(paths) == 0 {
		return doc
	}
	nl := "\n"
	if bytes.Contains(doc, []byte("\r\n")) {
		nl = "\r\n"
	}
	lines := strings.Split(strings.TrimRight(string(doc), "\r\n"), "\n")
	key := func(l string) (string, string) {
		k, v, _ := strings.Cut(strings.TrimSpace(l), ":")
		return strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
	}
	have := map[string]bool{}
	for _, l := range lines {
		if k, v := key(l); k == "disallow" {
			have[v] = true
		}
	}
	var add []string
	for _, p := range paths {
		if !have[p] {
			have[p] = true
			add = append(add, "Disallow: "+p)
		}
	}
	if len(add) == 0 {
		return doc
	}

	at := -1 // index after which the lines go
	inStar, seenRule := false, false
	for i, l := range lines {
		k, v := key(l)
		switch k {
		case "user-agent":
			if seenRule {
				inStar, seenRule = false, false
			}
			if v == "*" {
				inStar, at = true, i
			}
		case "allow", "disallow", "crawl-delay":
			seenRule = true
			if inStar {
				at = i
			}
		}
	}
	for i := range lines {
		lines[i] = strings.TrimRight(lines[i], "\r")
	}
	if at < 0 {
		lines = append(lines, "", "User-agent: *")
		at = len(lines) - 1
	}
	lines = append(lines[:at+1], append(add, lines[at+1:]...)...)
	return []byte(strings.Join(lines, nl) + nl)
}

// mergeSpec adds paths and schemas to an OpenAPI document without touching
// existing keys or reordering anything; new entries go at the end. If nothing
// is added or the document does not parse, it is returned unchanged.
func mergeSpec(doc []byte, paths, schemas map[string]any) []byte {
	top, err := members(doc)
	if err != nil {
		return doc
	}
	top, addedPaths, err := mergeInto(top, []string{"paths"}, paths)
	if err != nil {
		return doc
	}
	top, addedSchemas, err := mergeInto(top, []string{"components", "schemas"}, schemas)
	if err != nil || !addedPaths && !addedSchemas {
		return doc
	}
	return encodeMembers(top)
}

// member is one key of a JSON object, its value kept as the original bytes.
type member struct {
	key string
	val json.RawMessage
}

func members(raw []byte) ([]member, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, fmt.Errorf("not a JSON object")
	}
	var out []member
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return nil, err
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, err
		}
		out = append(out, member{key: t.(string), val: v})
	}
	return out, nil
}

func encodeMembers(ms []member) []byte {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, m := range ms {
		if i > 0 {
			b.WriteByte(',')
		}
		b.Write(marshal(m.key))
		b.WriteByte(':')
		b.Write(m.val)
	}
	b.WriteByte('}')
	return b.Bytes()
}

// mergeInto adds the entries of add that are not there yet, sorted by key, to
// the object at path inside ms, creating objects along the way. It reports
// whether anything was added.
func mergeInto(ms []member, path []string, add map[string]any) ([]member, bool, error) {
	if len(add) == 0 {
		return ms, false, nil
	}
	i := -1
	for j, m := range ms {
		if m.key == path[0] {
			i = j
		}
	}
	var inner []member
	if i >= 0 {
		var err error
		if inner, err = members(ms[i].val); err != nil {
			return nil, false, err
		}
	}
	added := false
	if len(path) > 1 {
		var err error
		if inner, added, err = mergeInto(inner, path[1:], add); err != nil {
			return nil, false, err
		}
	} else {
		have := map[string]bool{}
		for _, m := range inner {
			have[m.key] = true
		}
		keys := make([]string, 0, len(add))
		for k := range add {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if !have[k] {
				inner = append(inner, member{key: k, val: marshal(add[k])})
				added = true
			}
		}
	}
	if !added {
		return ms, false, nil
	}
	val := encodeMembers(inner)
	if i < 0 {
		return append(ms, member{key: path[0], val: val}), true, nil
	}
	ms[i].val = val
	return ms, true, nil
}

func marshal(v any) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
	return bytes.TrimRight(b.Bytes(), "\n")
}
