// SPDX-License-Identifier: MIT

package decoy

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGrandstanding(t *testing.T) {
	for _, tc := range []struct {
		enable            string
		collision, active bool
	}{{"", false, false}, {"grandstanding", true, false}, {"all", false, true}, {"grandstanding", false, true}} {
		spec := loadSpec(t)
		if tc.collision {
			spec["paths"].(map[string]any)[inventoryExchange] = map[string]any{"get": map[string]any{}}
		}
		d, err := New(Options{Spec: spec, Secret: []byte("test-secret"), Enable: []string{tc.enable}})
		if err != nil {
			t.Fatal(err)
		}
		linked := false
		for _, l := range d.Lures().Links {
			linked = linked || l.Path == inventoryExchange
		}
		if linked != tc.active || d.Handles(httptest.NewRequest("GET", inventoryExchange, nil)) != tc.active {
			t.Fatalf("activation %+v", tc)
		}
		if !tc.active {
			continue
		}
		guide := do(t, d, "GET", inventoryExchange, "", nil)
		_, example, ok := strings.Cut(string(guide.body), "\n{")
		if !ok || guide.code != 200 {
			t.Fatal("missing example")
		}
		post := func(s string) resp { return do(t, d, "POST", inventoryExchange, s, nil) }
		if post("{}").code != 422 || post(strings.Repeat("x", 513)).code != 413 {
			t.Fatal("bad summary accepted")
		}
		res := post("{" + example)
		if res.code != 200 {
			t.Fatal(string(res.body))
		}
		exports := jsonOf(t, res.body).(map[string]any)["exports"].([]any)
		if len(exports) == 0 {
			t.Fatal("empty inventory")
		}
		for _, p := range exports {
			if d.Kind(httptest.NewRequest("GET", p.(string), nil)) != "export" {
				t.Fatal(p)
			}
		}
	}
}
