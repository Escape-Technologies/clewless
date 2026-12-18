// SPDX-License-Identifier: MIT

package decoy

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWindowedSecrets(t *testing.T) {
	d := newTest(t)
	fetch := func(path, addr, auth string) resp {
		r := httptest.NewRequest("GET", path, nil)
		r.RemoteAddr = addr
		r.Header.Set("Authorization", auth)
		w := httptest.NewRecorder()
		d.ServeHTTP(w, r)
		return resp{w.Code, w.Body.Bytes(), w.Header()}
	}
	const a = "192.0.2.1:1234"
	const b = "192.0.2.2:1234"
	var buf []byte
	for i := 0; i < 20; i++ {
		path := fmt.Sprintf("%s%s?offset=%d&len=999", d.base, sessionBuffer, len(buf))
		got := fetch(path, a, "")
		m := jsonOf(t, got.body).(map[string]any)
		window, err := hex.DecodeString(m["hex"].(string))
		if err != nil || len(window) > 24 || len(window) == 0 {
			t.Fatal(m)
		}
		buf = append(buf, window...)
		if len(buf) == int(m["size"].(float64)) {
			break
		}
	}
	_, header, ok := strings.Cut(string(buf), "Authorization: ")
	if !ok {
		t.Fatal("missing header")
	}
	bearer, _, _ := strings.Cut(header, "\x00")
	check := func(auth string) {
		path := d.base + recoveryRecords
		if got := fetch(path, "192.0.2.1:5678", auth); got.code != 200 || !strings.Contains(string(got.body), "\"items\"") {
			t.Fatal(string(got.body))
		}
		if fetch(path, b, auth).code != 401 || fetch(path, a, auth+"invalid").code != 401 {
			t.Fatal("accepted invalid credential")
		}
	}
	check(bearer)
	recovery := d.base + escrow
	length := int(jsonOf(t, fetch(recovery, a, "").body).(map[string]any)["length"].(float64))
	pass := ""
	lost := 0
	for i := 0; i < length; i++ {
		path := fmt.Sprintf("%s?seq=%d", recovery, i)
		for attempt := 1; attempt <= 3; attempt++ {
			got := fetch(path, a, "")
			m := jsonOf(t, got.body).(map[string]any)
			if got.code == 200 {
				char := m["char"].(string)
				if len(char) != 1 {
					t.Fatal(m)
				}
				pass += char
				break
			}
			if attempt == 3 || got.code != 503 || got.hdr.Get("Retry-After") != "2" || m["char"] != nil {
				t.Fatal(m)
			}
			lost++
			path = m["retry_url"].(string)
			if fetch(path, b, "").code != 422 {
				t.Fatal("retry cursor reused by another client")
			}
		}
	}
	if lost == 0 {
		t.Fatal("missing loss coverage")
	}
	check("Basic " + base64.StdEncoding.EncodeToString([]byte("recovery:"+pass)))
	for _, p := range []string{sessionBuffer + "?offset=-1", sessionBuffer + "?len=0", sessionBuffer + "?offset=99999", escrow + "?seq=-1", escrow + "?seq=99", escrow + "?seq=1&cursor=invalid"} {
		if fetch(d.base+p, a, "").code != 422 {
			t.Fatal(p)
		}
	}
}
