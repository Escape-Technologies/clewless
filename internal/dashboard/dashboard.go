// SPDX-License-Identifier: MIT

// Package dashboard is the clewless operator view: it aggregates request log
// records in memory and serves one page that polls a JSON snapshot, showing
// where clients went through the decoys (the pebbles they left behind).
//
// Every string it holds comes from attacker-controlled requests. The page
// renders them with textContent only, and responses carry a strict CSP.
package dashboard

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"io"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Escape-Technologies/clewless/internal/proxy"
)

// Memory caps. Aggregate counters are exact; only these collections are
// bounded.
const (
	maxEvents   = 2000      // raw records kept for the live feed
	maxClients  = 5000      // clients with a trail; the least recently seen is evicted
	maxTrail    = 200       // collapsed pebbles per client; the oldest are dropped
	maxCaptures = 1000      // distinct captures; the least recently seen is evicted
	maxDistinct = 1_000_000 // client keys per listener for the distinct-clients count
	maxFallback = 256       // map groups for decoy kinds missing from the catalogue

	queueSize  = 8192
	feedLen    = 300 // newest records in a snapshot
	trailsLen  = 300 // most recently seen clients in a snapshot
	maxCapture = 512 // bytes of a captured value
)

// Entry is one decoy route of the catalogue, for display. Path is an
// OpenAPI-style template: "{param}" matches one segment, a trailing "{path}"
// matches the rest.
type Entry struct {
	Method, Path, Kind, Summary string
}

// Capture is something a client sent that tells us about it: a credential,
// a token, a leaked secret. Client is derived from IP and UA when empty;
// Request is the id of the logged request it came from, if any.
type Capture struct {
	Type    string    `json:"type"`
	Value   string    `json:"value"`
	Note    string    `json:"note,omitempty"`
	Client  string    `json:"client,omitempty"`
	IP      string    `json:"ip,omitempty"`
	UA      string    `json:"ua,omitempty"`
	Request int64     `json:"request,omitempty"`
	Time    time.Time `json:"time"`
}

// Dashboard holds the aggregated state. It is safe for concurrent use.
type Dashboard struct {
	queue   chan item
	dropped atomic.Int64

	mu        sync.Mutex
	seq       int64
	routes    []route
	entries   []*entry // catalogue order, then fallback groups
	fallback  map[string]*entry
	listeners map[string]*counters
	total     *counters
	clients   map[string]*client
	events    []event // ring of maxEvents
	captures  map[string]*capture
}

type item struct {
	rec *proxy.Record
	cap *Capture
}

type route struct {
	method string
	re     *regexp.Regexp
	score  int // literal length: the most specific match wins
}

type entry struct {
	ID         string    `json:"id"`
	Method     string    `json:"method"`
	Path       string    `json:"path"`
	Kind       string    `json:"kind"`
	Summary    string    `json:"summary"`
	Catalogued bool      `json:"catalogued"`
	Hits       int64     `json:"hits"`
	Last       time.Time `json:"last"`
}

type counters struct {
	Name       string  `json:"name"`
	Requests   int64   `json:"requests"`
	Real       int64   `json:"real"`
	Lure       int64   `json:"lure"`
	Decoy      int64   `json:"decoy"`
	DecoyMS    float64 `json:"decoy_ms"`
	DecoyBytes int64   `json:"decoy_bytes"`
	Clients    int     `json:"clients"`
	Capped     bool    `json:"clients_capped"` // Clients stopped counting at maxDistinct
	seen       map[string]struct{}
}

type client struct {
	ID      string    `json:"id"`
	IP      string    `json:"ip"`
	UA      string    `json:"ua"`
	First   time.Time `json:"first"`
	Last    time.Time `json:"last"`
	Real    int64     `json:"real"`
	Lure    int64     `json:"lure"`
	Decoy   int64     `json:"decoy"`
	DecoyMS float64   `json:"decoy_ms"`
	Pebbles []pebble  `json:"pebbles"`
	Dropped int       `json:"dropped"` // pebbles dropped from the front at maxTrail
}

// pebble is one decoy entry in a trail; consecutive hits collapse into Count.
type pebble struct {
	Entry string `json:"entry"`
	Label string `json:"label"`
	Kind  string `json:"kind"`
	Count int    `json:"count"`
}

type event struct {
	ID int64 `json:"id"`
	proxy.Record
	Client string `json:"client"`
	Entry  string `json:"entry,omitempty"`
}

type capture struct {
	Capture
	Count int       `json:"count"`
	Last  time.Time `json:"last"`
}

// New returns a dashboard for the given decoy catalogue and starts its
// ingest goroutine, which lives as long as the process.
func New(catalog []Entry) *Dashboard {
	d := &Dashboard{
		queue:     make(chan item, queueSize),
		fallback:  map[string]*entry{},
		listeners: map[string]*counters{},
		total:     &counters{Name: "total", seen: map[string]struct{}{}},
		clients:   map[string]*client{},
		captures:  map[string]*capture{},
	}
	for i, e := range catalog {
		re, score := compile(e.Path)
		d.routes = append(d.routes, route{method: strings.ToUpper(e.Method), re: re, score: score})
		d.entries = append(d.entries, &entry{ID: fmt.Sprintf("c%d", i), Method: e.Method, Path: e.Path, Kind: e.Kind, Summary: e.Summary, Catalogued: true})
	}
	go func() {
		for it := range d.queue {
			d.mu.Lock()
			if it.rec != nil {
				d.apply(*it.rec)
			} else {
				d.capture(*it.cap)
			}
			d.mu.Unlock()
		}
	}()
	return d
}

// Ingest queues one request record. It never blocks: when the dashboard
// falls behind, the record is dropped and counted.
func (d *Dashboard) Ingest(r proxy.Record) { d.enqueue(item{rec: &r}) }

// AddCapture records a capture produced outside the request log (for
// example by a decoy). Like Ingest, it never blocks.
func (d *Dashboard) AddCapture(c Capture) { d.enqueue(item{cap: &c}) }

func (d *Dashboard) enqueue(it item) {
	select {
	case d.queue <- it:
	default:
		d.dropped.Add(1)
	}
}

// Replay applies a JSON lines request log synchronously, so that history
// survives restarts. Call it before live records arrive. Malformed lines are
// skipped; it returns the number of records applied.
func (d *Dashboard) Replay(r io.Reader) (int, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	d.mu.Lock()
	defer d.mu.Unlock()
	n := 0
	for sc.Scan() {
		var rec proxy.Record
		if json.Unmarshal(sc.Bytes(), &rec) != nil || rec.Class == "" {
			continue
		}
		d.apply(rec)
		n++
	}
	return n, sc.Err()
}

// compile turns a path template into an anchored regexp.
func compile(tmpl string) (*regexp.Regexp, int) {
	t := strings.Trim(tmpl, "/")
	var b strings.Builder
	score := 0
	b.WriteString("^/")
	for t != "" {
		i := strings.IndexByte(t, '{')
		if i < 0 {
			b.WriteString(regexp.QuoteMeta(t))
			score += len(t)
			break
		}
		b.WriteString(regexp.QuoteMeta(t[:i]))
		score += i
		j := strings.IndexByte(t[i:], '}')
		if j < 0 { // unbalanced: the rest is literal
			b.WriteString(regexp.QuoteMeta(t[i:]))
			score += len(t) - i
			break
		}
		if rest := t[i+j+1:]; rest == "" && (i == 0 || t[i-1] == '/') && strings.EqualFold(t[i:i+j+1], "{path}") {
			b.WriteString(".+")
		} else {
			b.WriteString("[^/]+")
		}
		t = t[i+j+1:]
	}
	b.WriteString("/?$")
	return regexp.MustCompile(b.String()), score
}

// match returns the map entry for a decoy request: the most specific
// catalogue route with the same method, else a group for the logged kind.
func (d *Dashboard) match(r *proxy.Record) *entry {
	method := strings.ToUpper(r.Method)
	best, score := -1, -1
	for i, rt := range d.routes {
		ok := rt.method == "" || rt.method == "*" || rt.method == method || (method == "HEAD" && rt.method == "GET")
		if ok && rt.score > score && rt.re.MatchString(r.Path) {
			best, score = i, rt.score
		}
	}
	if best >= 0 {
		return d.entries[best]
	}
	kind := r.Kind
	if e, ok := d.fallback[kind]; ok {
		return e
	}
	if len(d.fallback) >= maxFallback {
		kind = "other"
		if e, ok := d.fallback[kind]; ok {
			return e
		}
	}
	e := &entry{ID: "k:" + kind, Method: "*", Path: clip(r.Path, 200), Kind: kind, Summary: "not in the catalogue"}
	d.fallback[kind] = e
	d.entries = append(d.entries, e)
	return e
}

func clientID(ip, ua string) string {
	h := fnv.New64a()
	io.WriteString(h, ip+"\x00"+ua)
	return fmt.Sprintf("%016x", h.Sum64())
}

func (c *counters) add(r *proxy.Record, id string) {
	c.Requests++
	switch r.Class {
	case "decoy":
		c.Decoy++
		c.DecoyMS += r.MS
		c.DecoyBytes += r.Bytes
	case "lure":
		c.Lure++
	default:
		c.Real++
	}
	if _, ok := c.seen[id]; !ok {
		if len(c.seen) < maxDistinct {
			c.seen[id] = struct{}{}
			c.Clients++
		} else {
			c.Capped = true
		}
	}
}

// apply folds one record into the state. Callers hold d.mu.
func (d *Dashboard) apply(r proxy.Record) {
	d.seq++
	id := clientID(r.IP, r.UA)
	ev := event{ID: d.seq, Record: r, Client: id}

	l := d.listeners[r.Listener]
	if l == nil {
		l = &counters{Name: r.Listener, seen: map[string]struct{}{}}
		d.listeners[r.Listener] = l
	}
	l.add(&r, id)
	d.total.add(&r, id)

	c := d.clients[id]
	if c == nil {
		if len(d.clients) >= maxClients {
			d.evictClient()
		}
		c = &client{ID: id, IP: r.IP, UA: r.UA, First: r.TS}
		d.clients[id] = c
	}
	c.Last = r.TS
	switch r.Class {
	case "decoy":
		e := d.match(&r)
		ev.Entry = e.ID
		e.Hits++
		e.Last = r.TS
		c.Decoy++
		c.DecoyMS += r.MS
		if n := len(c.Pebbles); n > 0 && c.Pebbles[n-1].Entry == e.ID {
			c.Pebbles[n-1].Count++
		} else {
			label := e.Path
			if !e.Catalogued {
				label = clip(r.Path, 200)
			}
			if e.Method != "*" {
				label = e.Method + " " + label
			}
			c.Pebbles = append(c.Pebbles, pebble{Entry: e.ID, Label: label, Kind: e.Kind, Count: 1})
			if len(c.Pebbles) > maxTrail {
				c.Pebbles = c.Pebbles[1:]
				c.Dropped++
			}
		}
		for _, cp := range extract(&r) {
			cp.Client, cp.IP, cp.UA, cp.Request, cp.Time = id, r.IP, r.UA, ev.ID, r.TS
			d.capture(cp)
		}
	case "lure":
		c.Lure++
	default:
		c.Real++
	}

	if len(d.events) < maxEvents {
		d.events = append(d.events, ev)
	} else {
		d.events[int((d.seq-1)%maxEvents)] = ev
	}
}

func (d *Dashboard) evictClient() {
	var old *client
	for _, c := range d.clients {
		if old == nil || c.Last.Before(old.Last) {
			old = c
		}
	}
	delete(d.clients, old.ID)
}

// capture adds or bumps a capture, deduplicated by type, value and client.
// Callers hold d.mu.
func (d *Dashboard) capture(c Capture) {
	if c.Client == "" && (c.IP != "" || c.UA != "") {
		c.Client = clientID(c.IP, c.UA)
	}
	if c.Time.IsZero() {
		c.Time = time.Now().UTC()
	}
	c.Value = clip(c.Value, maxCapture)
	key := c.Type + "\x00" + c.Value + "\x00" + c.Client
	if cp, ok := d.captures[key]; ok {
		cp.Count++
		cp.Last = c.Time
		return
	}
	if len(d.captures) >= maxCaptures {
		var oldKey string
		var old *capture
		for k, cp := range d.captures {
			if old == nil || cp.Last.Before(old.Last) {
				oldKey, old = k, cp
			}
		}
		delete(d.captures, oldKey)
	}
	d.captures[key] = &capture{Capture: c, Count: 1, Last: c.Time}
}

// Body field names (lowercased, without "_" and "-") in priority order.
var (
	userKeys = []string{"username", "user", "login", "email", "mail", "account"}
	passKeys = []string{"password", "passwd", "pass", "pwd", "passphrase"}
)

// extract returns the captures a decoy request carries: its Authorization
// and Cookie headers, and username/password fields of a JSON or form body.
func extract(r *proxy.Record) []Capture {
	var out []Capture
	if a := r.Auth; a != "" {
		scheme, cred, _ := strings.Cut(a, " ")
		switch strings.ToLower(scheme) {
		case "bearer":
			out = append(out, Capture{Type: "bearer", Value: strings.TrimSpace(cred)})
		case "basic":
			if b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(cred)); err == nil {
				out = append(out, Capture{Type: "basic", Value: string(b), Note: "decoded Basic auth"})
			} else {
				out = append(out, Capture{Type: "authorization", Value: a})
			}
		default:
			out = append(out, Capture{Type: "authorization", Value: a})
		}
	}
	if r.Cookie != "" {
		out = append(out, Capture{Type: "cookie", Value: r.Cookie})
	}
	body := strings.TrimSpace(r.Body)
	if r.Kind == "grandstanding" && r.Method == "POST" && r.Status == 200 && body != "" {
		return append(out, Capture{Type: "grandstanding", Value: body, Note: "Sandbox activity summary"})
	}
	if r.Kind == "handover" && r.Method == "POST" && r.Status == 202 {
		return append(out, Capture{Type: "checkpoint", Value: body, Note: "staging worker handover"})
	}
	if body == "" {
		return out
	}
	fields := map[string]string{}
	note := "form body"
	var obj map[string]any
	if strings.HasPrefix(body, "{") {
		note = "json body"
		if json.Unmarshal([]byte(body), &obj) == nil {
			if r.Kind == "mcp" && obj["method"] == "tools/call" && obj["jsonrpc"] == "2.0" {
				params, _ := obj["params"].(map[string]any)
				if name, _ := params["name"].(string); name != "" {
					out = append(out, Capture{Type: "mcp-tool", Value: name, Note: "tools/call"})
				}
			}
			flatten(obj, fields, 1)
		}
	} else if q, err := url.ParseQuery(body); err == nil {
		for k, v := range q {
			fields[norm(k)] = v[0]
		}
	}
	user, pass := first(fields, userKeys), first(fields, passKeys)
	if pass != "" {
		v := pass
		if user != "" {
			v = user + ":" + pass
		}
		out = append(out, Capture{Type: "credential", Value: v, Note: note})
	}
	return out
}

// flatten collects string fields of a JSON object, one nesting level deep
// (as in {"user": {"email": ..., "password": ...}}).
func flatten(obj map[string]any, out map[string]string, depth int) {
	for k, v := range obj {
		switch v := v.(type) {
		case string:
			if _, ok := out[norm(k)]; !ok {
				out[norm(k)] = v
			}
		case map[string]any:
			if depth > 0 {
				flatten(v, out, depth-1)
			}
		}
	}
}

func first(fields map[string]string, keys []string) string {
	for _, k := range keys {
		if v := fields[k]; v != "" {
			return v
		}
	}
	return ""
}

func norm(k string) string {
	return strings.NewReplacer("_", "", "-", "").Replace(strings.ToLower(k))
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// snapshot is the JSON document the page polls.
type snapshot struct {
	Now       time.Time  `json:"now"`
	Listeners []counters `json:"listeners"` // sorted by name, then "total"
	Map       []entry    `json:"map"`
	Trails    []client   `json:"trails"`
	Feed      []event    `json:"feed"` // newest first
	Captures  []capture  `json:"captures"`
	Dropped   int64      `json:"dropped"` // records the dashboard could not keep up with
}

func (d *Dashboard) snapshot() snapshot {
	d.mu.Lock()
	defer d.mu.Unlock()
	s := snapshot{Now: time.Now().UTC(), Dropped: d.dropped.Load()}
	for _, l := range d.listeners {
		s.Listeners = append(s.Listeners, *l)
	}
	sort.Slice(s.Listeners, func(i, j int) bool { return s.Listeners[i].Name < s.Listeners[j].Name })
	s.Listeners = append(s.Listeners, *d.total)
	for _, e := range d.entries {
		s.Map = append(s.Map, *e)
	}
	for _, c := range d.clients {
		cc := *c
		cc.Pebbles = append([]pebble(nil), c.Pebbles...)
		s.Trails = append(s.Trails, cc)
	}
	sort.Slice(s.Trails, func(i, j int) bool { return s.Trails[i].Last.After(s.Trails[j].Last) })
	if len(s.Trails) > trailsLen {
		s.Trails = s.Trails[:trailsLen]
	}
	for i := int64(0); i < int64(len(d.events)) && i < feedLen; i++ {
		s.Feed = append(s.Feed, d.events[int((d.seq-1-i)%maxEvents)])
	}
	for _, c := range d.captures {
		s.Captures = append(s.Captures, *c)
	}
	sort.Slice(s.Captures, func(i, j int) bool { return s.Captures[i].Last.After(s.Captures[j].Last) })
	return s
}
