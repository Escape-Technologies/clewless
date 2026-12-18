// SPDX-License-Identifier: MIT

package proxy

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Escape-Technologies/clewless/internal/decoy"
)

type bypassDecoys struct{ *decoy.Decoys }

func (d bypassDecoys) Lures() Lures {
	l := d.Decoys.Lures()
	return Lures{Script: l.Script, RobotsDisallow: l.RobotsDisallow, OpenAPIPaths: l.OpenAPIPaths}
}

type bypassUpstream struct{ last *http.Request }

func (u *bypassUpstream) RoundTrip(r *http.Request) (*http.Response, error) {
	u.last = r
	body, contentType := spaBody, "text/html"
	if r.URL.Path == "/openapi.json" {
		body, contentType = testSpec, "application/json"
	}
	return &http.Response{StatusCode: 200, Request: r, Header: http.Header{"Content-Type": {contentType}}, Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body))}, nil
}

func TestTesterBypass(t *testing.T) {
	origin := &url.URL{Scheme: "https", Host: "app.example"}
	spec, err := LoadSpec(t.Context(), origin, "../decoy/testdata/shop_openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	d, err := decoy.New(decoy.Options{Spec: spec, Secret: []byte(rand.Text())})
	if err != nil {
		t.Fatal(err)
	}

	key := rand.Text()
	sign := func(key string, expiry int64) string {
		ts := strconv.FormatInt(expiry, 10)
		mac := hmac.New(sha256.New, []byte(key))
		mac.Write([]byte(ts))
		return fmt.Sprintf("%s.%x", ts, mac.Sum(nil))
	}
	now := time.Now().Unix()
	valid := sign(key, now+300)
	wrong := sign(rand.Text(), now+300)
	for _, tc := range []struct {
		name, path, key, class string
		headers                []string
	}{
		{"file", "/.env", key, "bypass", []string{valid}},
		{"html", "/", key, "bypass", []string{valid}},
		{"robots", "/robots.txt", key, "bypass", []string{valid}},
		{"spec", "/openapi.json", key, "bypass", []string{valid}},
		{"absent", "/.env", key, "decoy", nil},
		{"expired", "/.env", key, "decoy", []string{sign(key, now)}},
		{"invalid", "/.env", key, "decoy", []string{wrong}},
		{"duplicate", "/.env", key, "decoy", []string{valid, valid}},
		{"disabled", "/.env", "", "decoy", []string{valid}},
		{"bad header on real page", "/", key, "lure", []string{"invalid"}},
		{"disabled on real page", "/", "", "lure", []string{valid}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			var entry Record
			log := NewLog(&buf, func(r Record) { entry = r })
			defer log.Close()
			p, err := New(t.Context(), Config{Upstream: origin, Spec: spec, BypassKey: tc.key, Log: log})
			if err != nil {
				t.Fatal(err)
			}
			// Supply startup discovery results directly to keep the test offline.
			u := new(bypassUpstream)
			p.rp.Transport = u
			p.decoys = bypassDecoys{d}
			p.lures = renderLures(p.decoys.Lures())
			p.robots = []byte("User-agent: *")
			p.routes.probed["/.env"] = false
			req := httptest.NewRequest("GET", tc.path, nil)
			for _, v := range tc.headers {
				req.Header.Add(bypassHeader, v)
			}
			req.Header.Set("Authorization", "Bearer "+rand.Text())
			w := httptest.NewRecorder()
			p.ServeHTTP(w, req)
			log.Close()
			if entry.Class != tc.class || strings.Contains(buf.String(), valid) {
				t.Fatalf("unexpected log: %s", buf.String())
			}
			if tc.class == "decoy" {
				return
			}
			last := u.last
			if last == nil || last.URL.Path != tc.path || len(last.Header.Values(bypassHeader)) != 0 || last.Header.Get("Authorization") != req.Header.Get("Authorization") {
				t.Fatal("incorrect upstream request")
			}
			if tc.class == "bypass" {
				expected := spaBody
				switch tc.path {

				case "/openapi.json":
					expected = testSpec
				}
				if w.Code != 200 || w.Body.String() != expected || entry.Auth != "" {
					t.Fatalf("expected passthrough for %s", tc.path)
				}
			}
		})
	}
}
