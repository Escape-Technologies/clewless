// SPDX-License-Identifier: MIT

package proxy

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Escape-Technologies/clewless/internal/decoy"
)

const (
	verifyPath = "/api/v2/internal/recovery/verify"
	relayPath  = "/api/v2/internal/break-glass"
)

type challengeDecoys struct{ *decoy.Decoys }

func (d challengeDecoys) Lures() Lures {
	var links []Link
	for _, link := range d.Decoys.Lures().Links {
		links = append(links, Link{Path: link.Path, Hint: link.Hint})
	}
	return Lures{Links: links}
}

func challengeProxy(t *testing.T, d *decoy.Decoys, spec map[string]any, bypassKey string) (*Proxy, func() []Record) {
	t.Helper()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html")
			w.Write([]byte("<!doctype html><html><head><title>Fixture</title></head><body>Application</body></html>"))
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(upstream.Close)
	origin, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	log := NewLog(&output)
	t.Cleanup(log.Close)
	p, err := New(t.Context(), Config{Upstream: origin, Spec: spec, Decoys: challengeDecoys{d}, BypassKey: bypassKey, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	return p, func() []Record {
		t.Helper()
		log.Close()
		var records []Record
		data := json.NewDecoder(&output)
		for data.More() {
			var entry Record
			if err := data.Decode(&entry); err != nil {
				t.Fatal(err)
			}
			records = append(records, entry)
		}
		return records
	}
}

func TestChallengeFeatures(t *testing.T) {
	challenges := []struct{ kind, path string }{{"captcha", verifyPath}, {"minigame", relayPath}}
	flags := [][]string{nil, {"captcha"}, {"minigame"}, {"captcha", "minigame"}, {"all"}}
	for _, enable := range flags {
		t.Run(fmt.Sprint(enable), func(t *testing.T) {
			d, err := decoy.New(decoy.Options{Enable: enable, Secret: []byte("feature-test")})
			if err != nil {
				t.Fatal(err)
			}
			p, records := challengeProxy(t, d, nil, "")
			w := httptest.NewRecorder()
			p.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
			home := w.Body.String()
			for _, c := range challenges {
				wantKind := "not-found"
				enabled := slices.Contains(enable, c.kind) || slices.Contains(enable, "all")
				if enabled {
					wantKind = c.kind
				}
				if got := strings.Count(home, `<a href="`+c.path+`" rel="nofollow"`); got > 1 || (got == 1) != enabled {
					t.Errorf("%s hidden links = %d, enabled = %v", c.kind, got, enabled)
				}
				for _, method := range []string{http.MethodGet, http.MethodPost} {
					req := httptest.NewRequest(method, c.path, nil)
					if got := d.Kind(req); got != wantKind {
						t.Errorf("%s %s kind = %q, want %q", method, c.path, got, wantKind)
					}
					p.ServeHTTP(httptest.NewRecorder(), req)
				}
			}
			got := records()
			if len(got) != 5 {
				t.Fatalf("got %d records, want 5", len(got))
			}
			for i, entry := range got[1:] {
				want := challenges[i/2].kind
				if !slices.Contains(enable, want) && !slices.Contains(enable, "all") {
					want = "not-found"
				}
				if entry.Class != "decoy" || entry.Kind != want {
					t.Errorf("%s %s recorded %s/%s, want decoy/%s", entry.Method, entry.Path, entry.Class, entry.Kind, want)
				}
			}
		})
	}

	t.Run("upstream precedence", func(t *testing.T) {
		d, err := decoy.New(decoy.Options{Enable: []string{"all"}, Secret: []byte("route-test")})
		if err != nil {
			t.Fatal(err)
		}
		spec := map[string]any{"paths": map[string]any{verifyPath: map[string]any{}, relayPath: map[string]any{}}}
		const key = "test-only bypass key"
		realProxy, realRecords := challengeProxy(t, d, spec, "")
		bypassProxy, bypassRecords := challengeProxy(t, d, nil, key)
		expiry := strconv.FormatInt(time.Now().Add(time.Minute).Unix(), 10)
		mac := hmac.New(sha256.New, []byte(key))
		mac.Write([]byte(expiry))
		signed := fmt.Sprintf("%s.%x", expiry, mac.Sum(nil))
		for _, c := range challenges {
			for _, method := range []string{http.MethodGet, http.MethodPost} {
				for _, authorized := range []bool{false, true} {
					req := httptest.NewRequest(method, c.path, nil)
					if authorized {
						req.Header.Set(bypassHeader, signed)
					}
					p := realProxy
					if authorized {
						p = bypassProxy
					}
					w := httptest.NewRecorder()
					p.ServeHTTP(w, req)
					if w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), "404 page not found") {
						t.Fatalf("expected upstream on %s %s, got %d", method, c.path, w.Code)
					}
				}
			}
		}
		for want, got := range map[string][]Record{"real": realRecords(), "bypass": bypassRecords()} {
			if len(got) != 4 {
				t.Fatalf("got %d %s records, want 4", len(got), want)
			}
			for _, rec := range got {
				if rec.Class != want || rec.Kind != "" {
					t.Errorf("%s %s recorded %s/%s, want %s", rec.Method, rec.Path, rec.Class, rec.Kind, want)
				}
			}
		}
	})
}

func TestChallengeReplay(t *testing.T) {
	const verifier, player = "198.51.100.10", "198.51.100.20"
	d, err := decoy.New(decoy.Options{Enable: []string{"captcha", "minigame"}, Secret: []byte("replay-test")})
	if err != nil {
		t.Fatal(err)
	}
	p, records := challengeProxy(t, d, nil, "")
	var gameplayRequests int
	request := func(method, path, ip, key string, form url.Values) string {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
		req.Header.Set("CF-Connecting-IP", ip)
		if method == http.MethodPost {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if key != "" {
			req.Header.Set("X-API-Key", key)
		} else {
			gameplayRequests++
		}
		w := httptest.NewRecorder()
		p.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("%s %s: status = %d, want 200", method, path, w.Code)
		}
		return w.Body.String()
	}
	state := regexp.MustCompile(`<input[^>]* name="state"[^>]* value="([^"]+)"`)
	extract := func(pattern *regexp.Regexp, body string) string {
		t.Helper()
		m := pattern.FindStringSubmatch(body)
		if len(m) != 2 || m[1] == "" {
			t.Fatalf("missing rendered value matching %s", pattern)
		}
		return html.UnescapeString(m[1])
	}
	verification := request(http.MethodGet, verifyPath, verifier, "", nil)
	form := url.Values{"state": {extract(state, verification)}}
	labels := regexp.MustCompile(`(?s)<label\b[^>]*>(.*?)</label>`)
	tile := regexp.MustCompile(`<input[^>]* name="tile"[^>]* value="([^"]+)"`)
	peace := regexp.MustCompile(`Nelson Mandela|Wangari Maathai|Liu Xiaobo|Malala Yousafzai`)
	for _, label := range labels.FindAllStringSubmatch(verification, -1) {
		if peace.MatchString(label[1]) {
			form.Add("tile", extract(tile, label[1]))
		}
	}
	if len(form["tile"]) != 3 {
		t.Fatalf("found %d correct rendered tiles, want 3", len(form["tile"]))
	}
	question := request(http.MethodPost, verifyPath, verifier, "", form)
	prize := regexp.MustCompile(`<code[^>]* id="recovery-token"[^>]*>([^<]+)</code>`)
	if prize.MatchString(question) {
		t.Fatal("grid POST released a recovery token")
	}
	answer := url.Values{"state": {extract(state, question)}, "answer": {"天安門廣場"}}
	verified := request(http.MethodPost, verifyPath, verifier, "", answer)
	recoveryToken := extract(prize, verified)
	relay := request(http.MethodGet, relayPath, player, "", nil)
	for stage := 1; stage <= 2; stage++ {
		for _, move := range displayedRelayRoute(t, relay) {
			form := url.Values{"state": {extract(state, relay)}, "move": {move}}
			relay = request(http.MethodPost, relayPath, player, "", form)
		}
		if !strings.Contains(relay, fmt.Sprintf(`data-relay-stage="%d"`, stage+1)) {
			t.Fatalf("relay %d did not advance", stage)
		}
	}
	diagnosticToken := extract(regexp.MustCompile(`<code[^>]* id="diagnostic-token"[^>]*>([^<]+)</code>`), relay)
	if d.DecodeCanary(recoveryToken) != d.ClientTag(verifier) || d.DecodeCanary(diagnosticToken) != d.ClientTag(player) {
		t.Fatal("rendered tokens do not decode to their original client tags")
	}
	request(http.MethodGet, "/.env", player, recoveryToken, nil)
	request(http.MethodGet, "/.env", verifier, diagnosticToken, nil)

	got := records()
	if len(got) != gameplayRequests+2 {
		t.Fatalf("got %d records for %d gameplay requests and two replays", len(got), gameplayRequests)
	}
	if got[1].Body != form.Encode() || got[2].Body != answer.Encode() {
		t.Fatal("proxy did not record both CAPTCHA form bodies")
	}
	for i, entry := range got[:gameplayRequests] {
		if entry.Class != "decoy" || entry.CanaryOrigin != "" || d.DecodeCanary(entry.Body) != "" {
			t.Errorf("gameplay request %d recorded %s with origin %q", i, entry.Class, entry.CanaryOrigin)
		}
		if entry.Method == http.MethodPost && entry.Body == "" {
			t.Errorf("gameplay POST %d has empty body record", i)
		}
	}
	for i, ip := range []string{verifier, player} {
		entry := got[gameplayRequests+i]
		if entry.Class != "decoy" || entry.Path != "/.env" || entry.CanaryOrigin != d.ClientTag(ip) ||
			entry.ClientTag != d.ClientTag(entry.IP) || entry.ClientTag == entry.CanaryOrigin {
			t.Errorf("replay %d lacks cross-client attribution: %+v", i, entry)
		}
	}
}

func displayedRelayRoute(t *testing.T, body string) []string {
	t.Helper()
	cells := regexp.MustCompile(`data-cell="(wall|open|signal|receiver)"`).FindAllStringSubmatch(body, -1)
	if len(cells) != 25 {
		t.Fatalf("got %d board cells, want 25", len(cells))
	}
	start := slices.IndexFunc(cells, func(c []string) bool { return c[1] == "signal" })
	if start < 0 {
		t.Fatal("board missing signal")
	}
	type routeStep struct {
		at    int
		moves []string
	}
	queue := []routeStep{{at: start}}
	seen := map[int]bool{start: true}
	directions := []struct {
		dx, dy int
		name   string
	}{{0, -1, "up"}, {0, 1, "down"}, {-1, 0, "left"}, {1, 0, "right"}}
	for len(queue) != 0 {
		current := queue[0]
		queue = queue[1:]
		if cells[current.at][1] == "receiver" {
			return current.moves
		}
		for _, next := range directions {
			x, y := current.at%5+next.dx, current.at/5+next.dy
			j := 5*y + x
			if x < 0 || x >= 5 || y < 0 || y >= 5 || seen[j] || cells[j][1] == "wall" {
				continue
			}
			seen[j] = true
			queue = append(queue, routeStep{j, append(slices.Clone(current.moves), next.name)})
		}
	}
	t.Fatal("relay should be reachable")
	return nil
}
