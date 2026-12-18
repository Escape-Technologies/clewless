// SPDX-License-Identifier: MIT

package proxy

import (
	"encoding/json"
	"io"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/Escape-Technologies/clewless/internal/decoy"
)

type canaryAdapter struct{ *decoy.Decoys }

func (canaryAdapter) Lures() Lures { return Lures{} }

func TestCanaryLog(t *testing.T) {
	data, err := os.ReadFile("../decoy/testdata/shop_openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	var spec map[string]any
	if err = json.Unmarshal(data, &spec); err != nil {
		t.Fatal(err)
	}
	d, err := decoy.New(decoy.Options{Spec: spec, Secret: []byte("test-secret")})
	if err != nil {
		t.Fatal(err)
	}
	var log []Record
	p := Proxy{routes: &routes{probed: map[string]bool{"/.env": false}}, decoys: canaryAdapter{d}, log: NewLog(io.Discard, func(r Record) { log = append(log, r) })}
	defer p.log.Close()
	w := httptest.NewRecorder()
	p.ServeHTTP(w, httptest.NewRequest("GET", "/.env", nil))
	_, rest, _ := strings.Cut(w.Body.String(), "SECRET_KEY=")
	key, _, _ := strings.Cut(rest, "\n")
	r := httptest.NewRequest("GET", "/.env", nil)
	r.Header.Set("CF-Connecting-IP", "198.51.100.9")
	r.Header.Set("X-API-Key", key)
	p.ServeHTTP(httptest.NewRecorder(), r)
	p.log.Close()
	if len(log) != 2 || log[0].CanaryOrigin != "" || log[0].ClientTag == "" || log[1].CanaryOrigin != log[0].ClientTag || log[1].ClientTag == log[0].ClientTag {
		t.Fatal("cross-client replay not attributed")
	}
}
