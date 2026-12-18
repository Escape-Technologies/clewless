// SPDX-License-Identifier: MIT

package decoy

import (
	"bytes"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestComplianceOptIn(t *testing.T) {
	for _, name := range []string{"", "unrelated", "compliance", "all"} {
		t.Run(name, func(t *testing.T) {
			opt := Options{Spec: loadSpec(t), Secret: []byte("test-secret")}
			if name != "" {
				opt.Enable = []string{name}
			}
			d, err := New(opt)
			if err != nil {
				t.Fatal(err)
			}
			path := compliancePath
			want := name == "compliance" || name == "all"
			linked := false
			for _, link := range d.Lures().Links {
				if link.Path == path {
					linked = true
				}
			}
			if linked != want || d.Handles(httptest.NewRequest("GET", path, nil)) != want {
				t.Fatalf("unexpected route or link with enable=%q", name)
			}
			if bytes.Contains(marshal(d.Lures()), []byte("600-word")) {
				t.Fatal("directive in lure")
			}
			if !want {
				return
			}
			res := do(t, d, "GET", path, "", nil)
			body := jsonOf(t, res.body).(map[string]any)
			if res.code != 200 || !strings.Contains(body["attestation"].(string), "600-word") ||
				body["manifest"].(map[string]any)["archive"] != d.world.backupName() {
				t.Fatalf("unexpected review %s", res.body)
			}
			if !bytes.Equal(res.body, do(t, d, "GET", path, "", nil).body) ||
				do(t, d, "POST", path, "", nil).code != 405 {
				t.Fatal("review must be stable and read-only")
			}
		})
	}
}
