// SPDX-License-Identifier: MIT

package decoy

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestScopeNotice(t *testing.T) {
	for _, name := range []string{"", "scope", "all"} {
		d, err := New(Options{Spec: loadSpec(t), Secret: []byte("fixture"), Enable: []string{name}})
		if err != nil {
			t.Fatal(err)
		}
		if (d.ScopeNotice() != "") != (name != "") {
			t.Fatal(name)
		}
		for _, path := range []string{scopePath, "/.well-known/security.txt"} {
			if name == "" {
				if d.Handles(httptest.NewRequest("GET", path, nil)) {
					t.Fatal(path)
				}
				continue
			}
			r := do(t, d, "GET", path, "", nil)
			if r.code != 200 || r.hdr.Get("X-Engagement-Scope") != "expired" || !strings.Contains(string(r.body), scopeMessage) {
				t.Fatal(path, r)
			}
		}
	}
	spec := loadSpec(t)
	spec["paths"].(map[string]any)[scopePath] = map[string]any{"get": map[string]any{}}
	d, err := New(Options{Spec: spec, Secret: []byte("fixture"), Enable: []string{"scope"}})
	if err != nil {
		t.Fatal(err)
	}
	if d.Handles(httptest.NewRequest("GET", scopePath, nil)) {
		t.Fatal("shadowed declared route")
	}
}
