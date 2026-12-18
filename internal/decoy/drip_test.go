// SPDX-License-Identifier: MIT

package decoy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

type notifyingRecorder struct {
	*httptest.ResponseRecorder
	flushed chan struct{}
	once    sync.Once
	mu      sync.Mutex
}

func (r *notifyingRecorder) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.ResponseRecorder.Write(p)
}

func (r *notifyingRecorder) Flush() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ResponseRecorder.Flush()
	r.once.Do(func() { close(r.flushed) })
}

func (r *notifyingRecorder) snapshot() ([]byte, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return bytes.Clone(r.Body.Bytes()), r.Flushed
}

func TestDripDownload(t *testing.T) {
	d := newTest(t)
	url := d.base + auditFile + "?download=1"
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		head := do(t, d, "HEAD", url, "", nil)
		if len(head.body) != 0 || time.Since(start) != 0 {
			t.Fatal("HEAD waited or returned bytes")
		}
		rec := &notifyingRecorder{ResponseRecorder: httptest.NewRecorder(), flushed: make(chan struct{})}
		done := make(chan struct{})
		go func() { d.ServeHTTP(rec, httptest.NewRequest("GET", url, nil)); close(done) }()
		<-rec.flushed
		synctest.Wait()
		body, flushed := rec.snapshot()
		if !flushed || len(body) != 512 || len(dripSlots) != 1 {
			t.Fatal("missing first chunk")
		}
		time.Sleep(time.Second)
		synctest.Wait()
		body, _ = rec.snapshot()
		if len(body) != 1024 {
			t.Fatal("expected second chunk at one second")
		}
		time.Sleep(10 * time.Minute)
		<-done
		size := strconv.Itoa(rec.Body.Len())
		if rec.Header().Get("Content-Length") != size || head.hdr.Get("Content-Length") != size || len(dripSlots) != 0 {
			t.Fatal("download incomplete")
		}
		if !bytes.Equal(rec.Body.Bytes(), do(t, d, "GET", d.base+auditFile, "", nil).body) {
			t.Fatal("snapshot differs")
		}
	})
}

func TestDripCapacityAndCancellation(t *testing.T) {
	d, other := newTest(t), newTest(t)
	url := d.base + auditLog + "?follow=1"
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var first *notifyingRecorder
		// One client gets at most dripPerClient slots.
		for range dripPerClient + 1 {
			go d.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(ctx, "GET", url, nil))
		}
		synctest.Wait()
		if len(dripSlots) != dripPerClient {
			t.Fatalf("one client holds %d slots", len(dripSlots))
		}
		for i := range cap(dripSlots) - dripPerClient {
			rec := &notifyingRecorder{ResponseRecorder: httptest.NewRecorder(), flushed: make(chan struct{})}
			if first == nil {
				first = rec
			}
			req := httptest.NewRequestWithContext(ctx, "GET", url, nil)
			req.Header.Set("X-Forwarded-For", fmt.Sprintf("198.51.100.%d", i+1))
			go d.ServeHTTP(rec, req)
		}
		<-first.flushed
		synctest.Wait()
		_, flushed := first.snapshot()
		if len(dripSlots) != cap(dripSlots) || !flushed {
			t.Fatal("stream slots not occupied")
		}
		start := time.Now()
		log := do(t, other, "GET", url, "", nil)
		csv := do(t, other, "GET", other.base+auditFile+"?download=1", "", nil)
		if time.Since(start) != 0 || !json.Valid(log.body) || len(csv.body) < 1024 {
			t.Fatal("expected immediate snapshot at capacity")
		}
		time.Sleep(2500 * time.Millisecond)
		synctest.Wait()
		body, _ := first.snapshot()
		lines := bytes.Split(bytes.TrimSpace(body), []byte("\n"))
		if len(lines) != 3 {
			t.Fatalf("got %d lines", len(lines))
		}
		for _, line := range lines {
			if !json.Valid(line) || !bytes.Contains(line, []byte(d.world.dbReplica)) {
				t.Fatalf("bad event %q", line)
			}
		}
		cancel()
		synctest.Wait()
		dripMu.Lock()
		clients := len(dripByClient)
		dripMu.Unlock()
		if len(dripSlots) != 0 || clients != 0 {
			t.Fatal("disconnect did not free all slots immediately")
		}
	})
}

func TestDripStreamEnds(t *testing.T) {
	d := newTest(t)
	synctest.Test(t, func(t *testing.T) {
		rec := httptest.NewRecorder()
		done := make(chan struct{})
		go func() { d.ServeHTTP(rec, httptest.NewRequest("GET", d.base+auditLog+"?follow=1", nil)); close(done) }()
		time.Sleep(dripMaxStream + time.Minute)
		synctest.Wait()
		select {
		case <-done:
		default:
			t.Fatal("followed log never ends")
		}
		if len(dripSlots) != 0 {
			t.Fatal("slot kept after the stream ended")
		}
	})
}
