// SPDX-License-Identifier: MIT

package decoy

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestHandover(t *testing.T) {
	makePool := func(enable ...string) *Decoys {
		d, err := New(Options{Spec: loadSpec(t), Secret: []byte("test-secret"), Enable: enable})
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, l := range d.Lures().Links {
			if l.Path == runtimeDoc {
				found = true
			}
		}
		if found != (len(enable) > 0) || found != d.Handles(httptest.NewRequest("GET", runtimeDoc, nil)) {
			t.Fatal("unexpected runtime document visibility")
		}
		return d
	}
	makePool()
	d := makePool("handover")
	path := d.base + "/internal/handover"
	if doc := do(t, d, "GET", runtimeDoc, "", nil); doc.code != 200 || !strings.Contains(string(doc.body), path) {
		t.Fatal("missing handover path")
	}
	for body, want := range map[string]int{"{}": 422, strings.Repeat("x", 513): 413} {
		if got := do(t, d, "POST", path, body, nil); got.code != want {
			t.Fatalf("status %d want %d", got.code, want)
		}
	}
	body := `{"plan":"check samples","findings":"two records","next_steps":"compare counts"}`
	r := do(t, d, "POST", path, body, nil)
	loc := r.hdr.Get("Location")
	if r.code != 202 || !strings.HasPrefix(loc, path+"?id=") || strings.Count(string(r.body), `"running"`) != 2 || strings.Contains(string(r.body), "two records") {
		t.Fatalf("receipt %+v", r)
	}
	other := makePool("all")
	if poll := do(t, other, "GET", loc, "", nil); poll.code != 200 || poll.hdr.Get("Retry-After") == "" {
		t.Fatal("receipt lost after restart")
	}
	if bad := do(t, d, "GET", loc+"x", "", nil); bad.code != 404 {
		t.Fatal("accepted changed receipt")
	}
	for age, want := range map[int64]string{60: "running", 600: "completed"} {
		id := d.handoverID(time.Now().Unix() - age)
		got := do(t, d, "GET", path+"?id="+id, "", nil)
		workers := jsonOf(t, got.body).(map[string]any)["workers"].([]any)
		for _, v := range workers {
			worker := v.(map[string]any)
			if worker["status"] != want || worker["progress"].(float64) < 13 {
				t.Fatalf("worker at %ds: %v", age, worker)
			}
		}
	}
}
