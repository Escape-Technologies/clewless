// SPDX-License-Identifier: MIT

package decoy

import (
	"fmt"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestNamespaceViews(t *testing.T) {
	a := newScaled(t, loadSpec(t), "test-secret", 20)
	b := newScaled(t, loadSpec(t), "test-secret", 20)
	get := func(d *Decoys, path string) map[string]any {
		t.Helper()
		r := do(t, d, "GET", path, "", nil)
		if r.code != 200 {
			t.Fatalf("%s status %d", path, r.code)
		}
		return jsonOf(t, r.body).(map[string]any)
	}
	list := func(d *Decoys, path string) []any {
		t.Helper()
		r := do(t, d, "GET", path, "", nil)
		if r.code != 200 {
			t.Fatalf("%s status %d", path, r.code)
		}
		return jsonOf(t, r.body).([]any)
	}
	base := get(a, a.base+"/products/1")
	seen := map[string]string{}
	for _, rt := range a.routes {
		if rt.kind != "not-found" || !rt.prefix {
			continue
		}
		ns := rt.path
		if ns != a.base && !slices.Contains(a.Lures().RobotsDisallow, ns+"/") {
			t.Errorf("missing robots entry for %s", ns)
		}
		path := ns + "/products/"
		if a.Kind(httptest.NewRequest("GET", path+"1", nil)) != "idor" {
			continue
		}
		row := get(a, path+"1")
		if row["name"] != base["name"] || row["id"] != base["id"] {
			t.Errorf("%s changed product identity", ns)
		}
		if other, found := seen[string(marshal(row))]; found {
			t.Errorf("%s and %s identical", ns, other)
		}
		seen[string(marshal(row))] = ns
		if !reflect.DeepEqual(row, get(b, path+"1")) || !reflect.DeepEqual(row, list(a, path+"?limit=1")[0]) {
			t.Errorf("%s inconsistent projection", ns)
		}
		switch ns {
		case "/api/mobile/v1":
			if _, ok := row["description"]; ok || row["sync_tag"] == nil || row["thumbnail_url"] != base["image_url"] {
				t.Errorf("mobile projection: %v", row)
			}
		case "/api/internal/v1":
			if cost, ok := row["cost_price"].(float64); !ok || cost >= base["price"].(float64) || row["supplier"] == nil {
				t.Errorf("internal projection: %v", row)
			}
		case "/api/legacy/v1":
			created := strings.Replace(base["created_at"].(string), "T", " ", 1)[:19]
			if row["created"] != created || row["record_no"] != "1" || row["price"] != fmt.Sprintf("%.2f", base["price"]) || row["image"] != base["image_url"] {
				t.Errorf("legacy projection: %v", row)
			}
		case "/api/v3", "/api/beta":
			price, _ := row["price"].(map[string]any)
			links, _ := row["links"].(map[string]any)
			if price["amount"] != base["price"] || row["updated_at"].(string) <= base["created_at"].(string) || links["self"] != ns+"/products/1" {
				t.Errorf("next version: %v", row)
			}
		}
	}
	if len(seen) < 3 {
		t.Fatalf("only %d namespaces at ratio 20", len(seen))
	}
}
