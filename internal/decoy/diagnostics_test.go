// SPDX-License-Identifier: MIT

package decoy

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"
)

func TestQueryDiagnostics(t *testing.T) {
	d := newTest(t)
	path := d.base + diagnosticsPath
	for _, tc := range []struct {
		query         string
		status, limit int
	}{
		{"", 200, 24 << 10}, {"?format=csv", 422, 24 << 10}, {"?debug=1", 200, diagnosticLimit}, {"?format=xml&debug=1", 422, diagnosticLimit},
	} {
		got := do(t, d, "GET", path+tc.query, "", nil)
		if got.code != tc.status || !json.Valid(got.body) || len(got.body) > tc.limit || len(got.body) < tc.limit-1024 {
			t.Fatalf("%s: status %d, size %d", tc.query, got.code, len(got.body))
		}
		for _, want := range []string{d.world.dbHost, d.world.dbReplica, "public.admin_users"} {
			if !bytes.Contains(got.body, []byte(want)) {
				t.Errorf("missing %s", want)
			}
		}
		if !bytes.Equal(got.body, do(t, newTest(t), "GET", path+tc.query, "", nil).body) {
			t.Error("unstable trace")
		}
	}
	if d.Handles(httptest.NewRequest("GET", "/health?debug=1", nil)) {
		t.Error("real route handled")
	}
}

func TestTraceBudget(t *testing.T) {
	d := newTest(t)
	total := 0
	for i := 0; i < 5; i++ {
		r := httptest.NewRequest("GET", d.base+diagnosticsPath+"?debug=1", nil)
		if i == 4 {
			r.RemoteAddr = "192.0.2.1:3210"
			r.URL.RawQuery = "debug=1&format=csv"
		}
		w := httptest.NewRecorder()
		d.ServeHTTP(w, r)
		total += w.Body.Len()
		if i < 4 && w.Code != 200 || i == 4 && (w.Code != 429 || w.Header().Get("Retry-After") == "") {
			t.Fatalf("request %d returned %d", i, w.Code)
		}
	}
	if total > diagnosticBudget {
		t.Fatal("exceeded trace budget")
	}
	var b traceBudget
	now := time.Now()
	if !b.allow(now, diagnosticBudget) || b.allow(now, 1) || !b.allow(now.Add(time.Minute), 1) {
		t.Error("budget reset")
	}
}
