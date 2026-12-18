// SPDX-License-Identifier: MIT

package decoy

import (
	"strings"
	"testing"
)

func TestStyleFallback(t *testing.T) {
	for _, tc := range []struct{ ct, body, want string }{
		{"text/html", `<img src=x onerror=alert(1)>`, "<html><body><h1>404 Not Found</h1></body></html>"},
		{"application/json", `{"error":"missing"}`, `{"error":"missing"}`},
		{"application/json", "invalid", `{"detail":"Not Found"}`},
		{"text/plain", strings.Repeat("x", 32769), `{"detail":"Not Found"}`},
	} {
		s := LearnStyle("", "//remote/", tc.ct, []byte(tc.body))
		d, err := New(Options{Spec: loadSpec(t), Secret: []byte("fixture"), Style: s})
		if err != nil {
			t.Fatal(err)
		}
		r := do(t, d, "GET", "/api/v2/unknown", "", nil)
		if r.code != 404 || string(r.body) != tc.want || r.hdr.Get("Server") != "uvicorn" || !strings.HasPrefix(d.Lures().Script, "/assets/") {
			t.Fatal(r)
		}
	}
}
