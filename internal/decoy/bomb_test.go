// SPDX-License-Identifier: MIT

package decoy

import (
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestBomb(t *testing.T) {
	const size = 64 << 20
	d, err := New(Options{Secret: []byte("s"), Bomb: size})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; d.bomb.get() == nil; i++ {
		if i > 300 {
			t.Fatal("bomb never built")
		}
		time.Sleep(100 * time.Millisecond)
	}
	get := func(path, accept string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		if accept != "" {
			r.Header.Set("Accept-Encoding", accept)
		}
		w := httptest.NewRecorder()
		d.ServeHTTP(w, r)
		return w
	}
	inflated := func(w *httptest.ResponseRecorder) int64 {
		zr, err := gzip.NewReader(w.Body)
		if err != nil {
			t.Fatal(err)
		}
		n, err := io.Copy(io.Discard, zr)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}

	file := get("/backups/latest.sql.gz", "")
	if file.Header().Get("Content-Encoding") != "" || file.Body.Len() > 4<<20 {
		t.Fatalf("gz file: encoding %q, %d bytes on the wire", file.Header().Get("Content-Encoding"), file.Body.Len())
	}
	if n := inflated(file); n < size {
		t.Fatalf("gz file inflates to %d bytes, want at least %d", n, size)
	}
	enc := get("/backup.sql", "gzip, deflate")
	if enc.Header().Get("Content-Encoding") != "gzip" || inflated(enc) < size {
		t.Fatalf("plain dump for a gzip client is not a bomb: %v", enc.Header())
	}
	// A client that did not ask for gzip gets the ordinary small dump.
	if plain := get("/backup.sql", ""); plain.Header().Get("Content-Encoding") != "" || plain.Body.Len() > 8<<20 {
		t.Fatalf("plain dump without gzip: %d bytes, %v", plain.Body.Len(), plain.Header())
	}
}
