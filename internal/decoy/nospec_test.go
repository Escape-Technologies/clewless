// SPDX-License-Identifier: MIT

package decoy

import (
	"strings"
	"testing"
)

// An upstream without a spec still gets a believable document, Swagger and
// ReDoc pages, and a decoy API one version above the API it was seen using,
// listing decoy operations only.
func TestNoSpecDocuments(t *testing.T) {
	small, err := New(Options{Secret: []byte("s"), APIPrefix: "/api/v3", Ratio: 1})
	if err != nil {
		t.Fatal(err)
	}
	big, err := New(Options{Secret: []byte("s"), APIPrefix: "/api/v3", Ratio: 20})
	if err != nil {
		t.Fatal(err)
	}
	if small.base != "/api/v4" {
		t.Fatalf("decoy base %s, want /api/v4", small.base)
	}
	if a, b := Operations(small.Lures().OpenAPIPaths), Operations(big.Lures().OpenAPIPaths); b <= a {
		t.Fatalf("ratio does not scale without a spec: %d vs %d", a, b)
	}
	doc := jsonOf(t, do(t, small, "GET", "/openapi.json", "", nil).body).(map[string]any)
	for p := range doc["paths"].(map[string]any) {
		if strings.HasPrefix(p, "/api/v3/") {
			t.Fatalf("document lists the real API: %s", p)
		}
	}
	for _, p := range []string{"/docs", "/redoc"} {
		r := do(t, small, "GET", p, "", nil)
		if r.code != 200 || !strings.Contains(string(r.body), "/openapi.json") {
			t.Fatalf("%s: %d", p, r.code)
		}
	}
}
