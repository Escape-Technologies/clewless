// SPDX-License-Identifier: MIT

package decoy

import (
	"encoding/base64"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBreadcrumbs(t *testing.T) {
	d := newTest(t)
	l := d.Lures()
	get := func(p string) string { return string(do(t, d, "GET", p, "", nil).body) }
	if !strings.Contains(l.Comment, "release.json under the top-level ops directory") || strings.Contains(l.Comment, releasePath) {
		t.Fatal(l.Comment)
	}
	_, tail, _ := strings.Cut(get("/.env"), "STORAGE_MANIFEST_PATH_B64=")
	encoded, _, _ := strings.Cut(tail, "\n")
	storage, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || string(storage) != storagePath {
		t.Fatalf("storage %q: %v", storage, err)
	}
	if !strings.Contains(get("/.git/logs/HEAD"), "replica lag at "+replicaPath) {
		t.Fatal("missing reflog breadcrumb")
	}
	js := get(l.Script)
	if !strings.Contains(js, `"/ops/" + "services.json"`) || strings.Contains(js, servicesPath) {
		t.Fatal("missing split path")
	}
	debug := get(d.base + "/internal/debug")
	for p, source := range map[string]string{releasePath: "html", storagePath: "env", replicaPath: "git", servicesPath: "js"} {
		if d.Kind(httptest.NewRequest("GET", p, nil)) != "breadcrumb-"+source {
			t.Errorf("wrong kind for %s", p)
		}
		if r := do(t, d, "GET", p, "", nil); r.code != 200 || jsonOf(t, r.body) == nil {
			t.Errorf("invalid report %s", p)
		}
		if l.OpenAPIPaths[p] != nil || strings.Contains(debug, p) {
			t.Errorf("listed %s", p)
		}
		for _, link := range l.Links {
			if link.Path == p {
				t.Errorf("linked %s", p)
			}
		}
	}
}

func TestBreadcrumbUpstreamCollision(t *testing.T) {
	spec := loadSpec(t)
	spec["paths"].(map[string]any)["/ops/{file}"] = map[string]any{"get": map[string]any{}}
	d := newScaled(t, spec, "test-secret", 0)
	for _, p := range []string{releasePath, storagePath, replicaPath, servicesPath} {
		if d.Handles(httptest.NewRequest("GET", p, nil)) || d.breadcrumb(p) != "" {
			t.Errorf("advertised or shadowed %s", p)
		}
	}
}
