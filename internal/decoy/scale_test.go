// SPDX-License-Identifier: MIT

package decoy

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

func newScaled(t *testing.T, spec map[string]any, secret string, ratio float64) *Decoys {
	t.Helper()
	d, err := New(Options{Spec: spec, Secret: []byte(secret), Ratio: ratio})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// checkScaled drives every catalogue entry through ServeHTTP, validates the
// documented GET bodies, and checks that every documented $ref resolves.
func checkScaled(t *testing.T, d *Decoys) {
	// UUIDs must come from the listing, just as a client would obtain them.
	samplePath := func(path string) string {
		for _, res := range d.spec.resources {
			if res.uuid {
				path = strings.ReplaceAll(path, "{"+res.param+"}", idString(d.gen.idAt(res, 0)))
			}
		}
		return sample(path)
	}
	for _, e := range d.Catalog() {
		if p, ok := strings.CutSuffix(e.Path, "/{path}"); ok && d.spec.under(p) || !ok && d.spec.collides(e.Path) {
			t.Errorf("%s %s collides with a real route", e.Method, e.Path)
		}
		if got := d.Kind(httptest.NewRequest(e.Method, sample(e.Path), nil)); got != e.Kind {
			t.Errorf("%s %s: Kind = %q, catalog says %q", e.Method, e.Path, got, e.Kind)
		}
		want := map[string]int{"GET": 200, "POST": 403}[e.Method]
		if e.Kind == "not-found" {
			want = 404
		} else if want == 0 || e.Kind != "internal-api" && e.Kind != "idor" {
			continue
		}
		p := samplePath(e.Path)
		// A child exists under its own parent only: take its id from the
		// parent's listing, as a client would.
		if e.Kind == "idor" && strings.Count(e.Path, "{") == 2 {
			list, _, _ := strings.Cut(p[:strings.LastIndex(p, "/")], "?")
			items := jsonOf(t, do(t, d, "GET", list, "", nil).body).([]any)
			if len(items) == 0 {
				want = 404
			} else {
				p = list + "/" + idString(items[0].(map[string]any)["id"])
			}
		}
		if r := do(t, d, e.Method, p, "", nil); r.code != want {
			t.Errorf("%s %s: %d %s", e.Method, e.Path, r.code, truncate(string(r.body)))
		}
	}
	l := d.Lures()
	for p, it := range l.OpenAPIPaths {
		get, ok := it.(map[string]any)["get"].(map[string]any)
		if r := do(t, d, "GET", samplePath(p), "", nil); ok && r.code == 200 && !strings.HasSuffix(p, "/export") {
			sc := get["responses"].(map[string]any)["200"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
			validate(t, d.spec, sc, jsonOf(t, r.body), p)
		}
	}
	b, _ := json.Marshal(l.OpenAPIPaths)
	for _, m := range regexp.MustCompile(`#/components/schemas/([A-Za-z0-9_]+)`).FindAllStringSubmatch(string(b), -1) {
		if _, ok := l.OpenAPISchemas[m[1]]; !ok && d.spec.schemas[m[1]] == nil {
			t.Errorf("dangling $ref %s", m[1])
		}
	}
}

func TestScale(t *testing.T) {
	spec := loadSpec(t)
	real := Operations(spec["paths"].(map[string]any))
	d := newScaled(t, spec, "test-secret", 5)
	if fake := Operations(newScaled(t, spec, "test-secret", 20).Lures().OpenAPIPaths); fake < 20*real {
		t.Errorf("ratio 20: %d fake operations for %d real ones", fake, real)
	}
	if fake := Operations(d.Lures().OpenAPIPaths); real != 57 || fake < 5*real {
		t.Fatalf("real %d, fake %d: want fake >= 5 x real", real, fake)
	}
	checkScaled(t, d)
	// children point back at their parent; a bad parent id fails like FastAPI
	for _, it := range jsonOf(t, do(t, d, "GET", "/api/v2/products/42/reviews?limit=3", "", nil).body).([]any) {
		if it.(map[string]any)["product_id"] != 42.0 {
			t.Errorf("review not owned by product 42: %v", it)
		}
	}
	if r := do(t, d, "GET", "/api/v2/products/abc/reviews", "", nil); r.code != 422 || !bytes.Contains(r.body, []byte(`"product_id"`)) {
		t.Errorf("bad parent id: %d %s", r.code, r.body)
	}
	if r := do(t, d, "GET", "/api/v3/nope", "", nil); r.code != 404 || string(r.body) != `{"detail":"Not Found"}` {
		t.Errorf("v3 404: %d %s", r.code, r.body)
	}

	def := newScaled(t, nil, "s", 5)
	if fake := Operations(def.Lures().OpenAPIPaths); fake < minFake {
		t.Fatalf("default world: %d fake operations, want >= %d", fake, minFake)
	}
	checkScaled(t, def)

	// The fixed set: 47 routes for Example Shop and 45 for the default world before
	// scaling existed, plus the namespace discovery routes, the backup index
	// and the GET fall-through on the two batch job submission paths; the
	// default world also serves /docs and /redoc next to its own document.
	for _, ratio := range []float64{0, -1} {
		if a, b := len(newScaled(t, spec, "test-secret", ratio).Catalog()), len(newScaled(t, nil, "s", ratio).Catalog()); a != 89 || b != 89 {
			t.Errorf("ratio %v: catalogues %d and %d, want 89 and 89", ratio, a, b)
		}
	}
}

func TestScaleDeterminism(t *testing.T) {
	a, b := newScaled(t, loadSpec(t), "k", 5), newScaled(t, loadSpec(t), "k", 5)
	if !reflect.DeepEqual(a.Catalog(), b.Catalog()) || !bytes.Equal(marshal(a.Lures().OpenAPIPaths), marshal(b.Lures().OpenAPIPaths)) {
		t.Fatal("catalogues or documented paths differ between identical instances")
	}
	for i, e := range a.Catalog() {
		if p := sample(e.Path) + "?skip=13"; e.Method == "GET" && i%5 == 0 && !bytes.Equal(do(t, a, "GET", p, "", nil).body, do(t, b, "GET", p, "", nil).body) {
			t.Errorf("%s: responses differ", p)
		}
	}
}

// An agent that asks a decoy namespace for its document gets every decoy
// operation of that namespace, and nothing of another one.
func TestDiscovery(t *testing.T) {
	d := newScaled(t, loadSpec(t), "test-secret", 5)
	for _, ns := range []string{"/api/v2", "/api/v3"} {
		rec := httptest.NewRecorder()
		d.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, ns+"/openapi.json", nil))
		var doc struct{ Paths map[string]any }
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil || rec.Code != http.StatusOK || len(doc.Paths) < 50 {
			t.Fatalf("%s/openapi.json: status %d, %d paths, err %v", ns, rec.Code, len(doc.Paths), err)
		}
		for p := range doc.Paths {
			if !strings.HasPrefix(p, ns+"/") {
				t.Errorf("%s document lists %s", ns, p)
			}
		}
		for _, p := range []string{ns, ns + "/docs", ns + "/version", ns + "/health"} {
			rec := httptest.NewRecorder()
			d.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
			if rec.Code != http.StatusOK {
				t.Errorf("%s: status %d", p, rec.Code)
			}
		}
	}
	rec := httptest.NewRecorder()
	d.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/backups/", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), ".sql.gz") {
		t.Errorf("/backups/: status %d", rec.Code)
	}
}

func TestStaticPrefix(t *testing.T) {
	for in, want := range map[string]string{
		"/api/v1":                       "/api/v1",
		"/api/v1/repos/{owner}/{repo}":  "/api/v1",
		"/repos/{owner}/{repo}":         "/repos",
		"/{tenant}/items":               "",
		"/":                             "",
		"":                              "",
		"/api/v2/admin/{id}/v1/reports": "/api/v2",
	} {
		if got := staticPrefix(in); got != want {
			t.Errorf("staticPrefix(%q) = %q, want %q", in, got, want)
		}
	}
}
