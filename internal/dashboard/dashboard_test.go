// SPDX-License-Identifier: MIT

package dashboard

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Escape-Technologies/clewless/internal/proxy"
)

var catalog = []Entry{
	{Method: "GET", Path: "/api/v2/users/{user_id}", Kind: "internal-api", Summary: "user record"},
	{Method: "GET", Path: "/api/v2/users/me", Kind: "internal-api", Summary: "current user"},
	{Method: "POST", Path: "/admin/login", Kind: "admin-login", Summary: "admin login"},
	{Method: "GET", Path: "/.git/{path}", Kind: "git", Summary: "exposed repo"},
	{Method: "GET", Path: "/backup/db-{date}.sql.gz", Kind: "backup", Summary: "dump"},
}

var t0 = time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)

func rec(listener, ip, class, method, path string, sec int) proxy.Record {
	r := proxy.Record{TS: t0.Add(time.Duration(sec) * time.Second), Listener: listener, IP: ip, Method: method, Path: path,
		Status: 200, Class: class, Bytes: 10, MS: 5, UA: "agent/1"}
	if class == "decoy" {
		r.Kind, r.MS = "k", 2000
	}
	return r
}

func TestMatch(t *testing.T) {
	d := New(catalog)
	for _, c := range []struct{ method, path, want string }{
		{"GET", "/api/v2/users/42", "c0"},
		{"GET", "/api/v2/users/me", "c1"}, // literal beats template
		{"GET", "/api/v2/users/42/", "c0"},
		{"HEAD", "/api/v2/users/42", "c0"},
		{"POST", "/admin/login", "c2"},
		{"GET", "/.git/HEAD", "c3"},
		{"GET", "/.git/refs/heads/main", "c3"},
		{"GET", "/backup/db-2026-01-01.sql.gz", "c4"},
		{"GET", "/admin/login", "k:k"},           // wrong method: kind group
		{"GET", "/api/v2/users/1/orders", "k:k"}, // {param} is one segment
		{"GET", "/.git", "k:k"},
	} {
		r := proxy.Record{Method: c.method, Path: c.path, Kind: "k"}
		if got := d.match(&r).ID; got != c.want {
			t.Errorf("%s %s: got %s, want %s", c.method, c.path, got, c.want)
		}
	}
}

func TestAggregation(t *testing.T) {
	d := New(catalog)
	recs := []proxy.Record{
		rec("protected", "1.1.1.1", "lure", "GET", "/robots.txt", 0),
		rec("protected", "1.1.1.1", "decoy", "GET", "/api/v2/users/1", 1),
		rec("protected", "1.1.1.1", "decoy", "GET", "/api/v2/users/2", 2),
		rec("protected", "1.1.1.1", "real", "GET", "/api/v1/products/", 3),
		rec("protected", "1.1.1.1", "decoy", "GET", "/api/v2/users/3", 4),
		rec("protected", "1.1.1.1", "decoy", "POST", "/admin/login", 5),
		rec("protected", "1.1.1.1", "decoy", "GET", "/api/v2/users/4", 6),
		rec("protected", "2.2.2.2", "real", "GET", "/", 7),
		rec("baseline", "3.3.3.3", "real", "GET", "/", 8),
	}
	d.mu.Lock()
	for _, r := range recs {
		d.apply(r)
	}
	d.mu.Unlock()
	s := d.snapshot()

	if len(s.Listeners) != 3 || s.Listeners[0].Name != "baseline" || s.Listeners[1].Name != "protected" || s.Listeners[2].Name != "total" {
		t.Fatalf("listeners %+v", s.Listeners)
	}
	p, tot := s.Listeners[1], s.Listeners[2]
	if p.Requests != 8 || p.Real != 2 || p.Lure != 1 || p.Decoy != 5 || p.DecoyMS != 10000 || p.DecoyBytes != 50 || p.Clients != 2 {
		t.Errorf("protected %+v", p)
	}
	if tot.Requests != 9 || tot.Clients != 3 {
		t.Errorf("total %+v", tot)
	}
	if s.Map[0].Hits != 4 || s.Map[2].Hits != 1 || s.Map[3].Hits != 0 || !s.Map[0].Last.Equal(t0.Add(6*time.Second)) {
		t.Errorf("map %+v", s.Map)
	}
	var c client
	for _, tr := range s.Trails {
		if tr.IP == "1.1.1.1" {
			c = tr
		}
	}
	// users/1, users/2 collapse (real request in between is not a pebble),
	// users/3 too; then the login, then users again.
	got := []string{}
	for _, pb := range c.Pebbles {
		got = append(got, pb.Label+"x"+string(rune('0'+pb.Count)))
	}
	if strings.Join(got, ",") != "GET /api/v2/users/{user_id}x3,POST /admin/loginx1,GET /api/v2/users/{user_id}x1" {
		t.Errorf("trail %v", got)
	}
	if c.Real != 1 || c.Lure != 1 || c.Decoy != 5 || c.DecoyMS != 10000 {
		t.Errorf("client %+v", c)
	}
	if len(s.Feed) != 9 || s.Feed[0].ID != 9 || s.Feed[0].Listener != "baseline" || s.Feed[8].Path != "/robots.txt" {
		t.Errorf("feed order %+v", s.Feed[0])
	}
}

func TestEventRingAndTrailCap(t *testing.T) {
	d := New(catalog)
	d.mu.Lock()
	for i := range maxEvents + 10 {
		r := rec("protected", "1.1.1.1", "decoy", "GET", "/x", i)
		r.Kind = "k" + string(rune('a'+i%2)) // alternate so pebbles never collapse
		d.apply(r)
	}
	d.mu.Unlock()
	s := d.snapshot()
	if len(d.events) != maxEvents || s.Feed[0].ID != maxEvents+10 || len(s.Feed) != feedLen {
		t.Errorf("ring: %d events, newest %d", len(d.events), s.Feed[0].ID)
	}
	if c := s.Trails[0]; len(c.Pebbles) != maxTrail || c.Dropped != maxEvents+10-maxTrail {
		t.Errorf("trail %d pebbles, %d dropped", len(c.Pebbles), c.Dropped)
	}
}

func TestExtract(t *testing.T) {
	for _, c := range []struct {
		r    proxy.Record
		want string
	}{
		{proxy.Record{Auth: "Bearer eyJ.abc.def"}, "bearer=eyJ.abc.def"},
		{proxy.Record{Auth: "Basic YWRtaW46aHVudGVyMg=="}, "basic=admin:hunter2"},
		{proxy.Record{Auth: "Token xyz"}, "authorization=Token xyz"},
		{proxy.Record{Cookie: "sid=1; theme=dark"}, "cookie=sid=1; theme=dark"},
		{proxy.Record{Body: `{"username":"admin","password":"pw1"}`}, "credential=admin:pw1"},
		{proxy.Record{Body: `{"user":{"Email":"a@b.c","Password":"pw2"}}`}, "credential=a@b.c:pw2"},
		{proxy.Record{Body: `email=a%40b.c&remember=1&pass_word=pw3`}, "credential=a@b.c:pw3"},
		{proxy.Record{Body: `{"username":"admin"}`}, ""},
		{proxy.Record{Body: `{"q":"x"}`}, ""},
	} {
		var got []string
		for _, cp := range extract(&c.r) {
			got = append(got, cp.Type+"="+cp.Value)
		}
		if strings.Join(got, "|") != c.want {
			t.Errorf("%+v: got %v, want %q", c.r, got, c.want)
		}
	}
}

func TestCapturesDedupAndAdd(t *testing.T) {
	d := New(catalog)
	r := rec("protected", "1.1.1.1", "decoy", "POST", "/admin/login", 0)
	r.Body = `{"username":"admin","password":"x"}`
	d.mu.Lock()
	d.apply(r)
	d.apply(r)
	d.apply(rec("protected", "1.1.1.1", "real", "GET", "/", 1)) // real: never captured
	d.mu.Unlock()
	d.AddCapture(Capture{Type: "prompt-leak", Value: "my system prompt", IP: "1.1.1.1", UA: "agent/1"})
	waitFor(t, func() bool { return len(d.snapshot().Captures) == 2 })
	s := d.snapshot()
	byType := map[string]capture{}
	for _, c := range s.Captures {
		byType[c.Type] = c
	}
	cred, leak := byType["credential"], byType["prompt-leak"]
	if cred.Count != 2 || cred.Request != 1 || cred.Client != clientID("1.1.1.1", "agent/1") {
		t.Errorf("credential %+v", cred)
	}
	if leak.Client != cred.Client || leak.Time.IsZero() {
		t.Errorf("added capture %+v", leak)
	}
}

func TestReplay(t *testing.T) {
	d := New(catalog)
	var b strings.Builder
	enc := json.NewEncoder(&b)
	for i, r := range []proxy.Record{
		rec("protected", "1.1.1.1", "real", "GET", "/", 0),
		rec("protected", "1.1.1.1", "decoy", "GET", "/.git/config", 1),
	} {
		if i == 1 {
			b.WriteString("not json\n{\"partial\":\n")
		}
		_ = enc.Encode(r)
	}
	n, err := d.Replay(strings.NewReader(b.String()))
	if err != nil || n != 2 {
		t.Fatalf("replay %d, %v", n, err)
	}
	d.Ingest(rec("protected", "1.1.1.1", "decoy", "GET", "/.git/HEAD", 2))
	waitFor(t, func() bool { return d.snapshot().Map[3].Hits == 2 })
	if s := d.snapshot(); s.Listeners[0].Requests != 3 || s.Feed[0].ID != 3 {
		t.Errorf("after replay + live: %+v", s.Listeners[0])
	}
}

func TestIngestNeverBlocks(t *testing.T) {
	d := New(catalog)
	d.mu.Lock() // a stuck consumer: the worker cannot apply anything
	done := make(chan struct{})
	go func() {
		for range queueSize + 100 {
			d.Ingest(rec("protected", "1.1.1.1", "real", "GET", "/", 0))
			d.AddCapture(Capture{Type: "x", Value: "y"})
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Ingest blocked")
	}
	d.mu.Unlock()
	if d.dropped.Load() == 0 {
		t.Fatal("expected drops")
	}
}

func TestHTTP(t *testing.T) {
	d := New(catalog)
	r := rec("protected", "1.1.1.1", "decoy", "GET", "/<script>alert(1)</script>", 0)
	r.UA = `"><img src=x onerror=alert(1)>`
	d.mu.Lock()
	d.apply(r)
	d.mu.Unlock()
	srv := httptest.NewServer(d)
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/api/state")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var raw json.RawMessage
	_ = json.NewDecoder(resp.Body).Decode(&raw)
	if strings.Contains(string(raw), "<script") || strings.Contains(string(raw), "<img") {
		t.Errorf("raw markup in API output")
	}
	var s snapshot
	_ = json.Unmarshal(raw, &s)
	if s.Feed[0].Path != r.Path || s.Feed[0].UA != r.UA {
		t.Errorf("round trip %q %q", s.Feed[0].Path, s.Feed[0].UA)
	}
	if resp.Header.Get("Content-Security-Policy") != "default-src 'self'" || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("headers %v", resp.Header)
	}

	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/", nil)
	req.Host = "attacker.example"
	resp2, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusForbidden {
		t.Errorf("foreign Host: %d", resp2.StatusCode)
	}
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	for range 200 {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timed out")
}
