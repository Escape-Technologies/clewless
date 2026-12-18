// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/Escape-Technologies/clewless/internal/decoy"
	"github.com/Escape-Technologies/clewless/internal/proxy"
)

type sampleTransport func(*http.Request) (*http.Response, error)

func (f sampleTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestLearnUpstreamStyle(t *testing.T) {
	const missing = "<html><h1>Page unavailable</h1></html>"
	var hits int
	old := http.DefaultTransport
	defer func() { http.DefaultTransport = old }()
	http.DefaultTransport = sampleTransport(func(r *http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		hits++
		w.Header().Set("Server", "example")
		w.Header().Set("Set-Cookie", "private=1")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path == "/" {
			fmt.Fprint(w, `<title>Orchid Shop</title><link href="//remote/demo.css"><script src='/resources/store.js?v=1'></script>`)
			return w.Result(), nil
		}
		w.WriteHeader(404)
		fmt.Fprint(w, missing)
		return w.Result(), nil
	})
	u, _ := url.Parse("https://example.test")
	raw, err := os.ReadFile("../../internal/decoy/testdata/shop_openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	var spec map[string]any
	if err = json.Unmarshal(raw, &spec); err != nil {
		t.Fatal(err)
	}
	delete(spec, "info")
	cfg := proxy.Config{Upstream: u, Spec: spec}
	ctx := context.Background()
	s, err := cfg.Discover(ctx)
	if err != nil {
		t.Fatal(err)
	}
	n := hits
	d, err := decoy.New(decoy.Options{Secret: []byte("fixture"), Spec: spec, Name: s.Title, Style: decoy.LearnStyle(s.Server, s.AssetDir, s.ContentType, s.NotFound)})
	if err != nil {
		t.Fatal(err)
	}
	cfg.Decoys = decoys{d}
	if _, err = proxy.New(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	chunk := d.Lures().Script
	if !strings.HasPrefix(chunk, "/resources/admin-tools-") {
		t.Fatal(chunk)
	}
	for _, path := range []string{"/api/v2/missing", "/backups/missing", chunk, chunk + ".map", "/api/v2/products/?limit=25"} {
		w := httptest.NewRecorder()
		d.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Header().Get("Server") != "example" || w.Header().Get("Set-Cookie") != "" || w.Header().Get("Content-Length") != strconv.Itoa(w.Body.Len()) {
			t.Fatal(path, w.Header())
		}
		if strings.HasSuffix(path, "missing") {
			if w.Code != 404 || w.Body.String() != missing || w.Header().Get("Content-Type") != "text/html; charset=utf-8" {
				t.Fatal(path, w)
			}
		} else if w.Code != 200 {
			t.Fatal(path, w.Code)
		}
		if strings.Contains(path, "products") && !strings.Contains(w.Body.String(), "Orchid") {
			t.Fatal("missing title-derived product names")
		}
	}
	if hits != n {
		t.Fatal("repeated discovery")
	}
}
