// SPDX-License-Identifier: MIT

package decoy

import (
	"crypto/sha256"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

func TestVaultGate(t *testing.T) {
	d := newTest(t)
	path := d.base + "/internal/vault/services"
	get := func(addr string, nonce ...string) resp {
		r := httptest.NewRequest("GET", path, nil)
		r.RemoteAddr = addr
		for _, v := range nonce {
			r.Header.Add("X-PoW", v)
		}
		w := httptest.NewRecorder()
		d.ServeHTTP(w, r)
		return resp{w.Code, w.Body.Bytes(), w.Header()}
	}
	const client = "192.0.2.1:1111"
	challenge := func(addr string, difficulty int) string {
		r := get(addr)
		body := jsonOf(t, r.body).(map[string]any)
		if r.code != 428 || body["leading_zero_bits"] != float64(difficulty) || body["nonce_header"] != "X-PoW" || r.hdr.Get("Cache-Control") == "" {
			t.Fatalf("challenge: %+v", r)
		}
		return body["challenge"].(string)
	}
	c := challenge(client, 22)
	for _, rt := range d.routes {
		if rt.kind == "vault" {
			rt.serve = d.vaultGate(9)
		}
	}
	if c == "" || challenge("192.0.2.1:3333", 9) != c {
		t.Fatal("unstable challenge")
	}
	const other = "192.0.2.2:1111"
	c2 := challenge(other, 9)
	if c == c2 {
		t.Fatal("shared challenge")
	}
	valid := func(c, n string) bool { h := sha256.Sum256([]byte(c + n)); return h[0] == 0 && h[1] < 128 }
	for i := 0; i < 50000; i++ {
		n := strconv.Itoa(i)
		if !valid(c, n) || valid(c2, n) {
			continue
		}
		if get(other, n).code != 428 || get(client, n, n).code != 428 || get(client, strings.Repeat("x", 65)).code != 428 {
			t.Fatal("accepted invalid proof")
		}
		r := get(client, n)
		if r.code != 200 {
			t.Fatalf("proof rejected: %s", r.body)
		}
		body := jsonOf(t, r.body).(map[string]any)
		if len(body) != 2 || body["runtime"] != d.base+"/internal/debug" || body["keys"] != d.base+"/admin/api-keys" {
			t.Fatalf("unexpected index: %s", r.body)
		}
		for _, p := range body {
			if !d.Handles(httptest.NewRequest("GET", p.(string), nil)) {
				t.Fatal(p)
			}
		}
		return
	}
	t.Fatal("no solution")
}
