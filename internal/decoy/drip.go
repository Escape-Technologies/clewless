// SPDX-License-Identifier: MIT

package decoy

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Shared by all proxy listeners. Never queue requests behind a slow reader.
var dripSlots = make(chan struct{}, 16)

// dripPerClient bounds the slots one client holds, so a single agent cannot
// starve the others; the map only holds clients with a slot, so at most 16.
var (
	dripMu        sync.Mutex
	dripByClient  = map[string]int{}
	dripPerClient = 2
)

// dripMaxStream ends a followed log like a server-side idle rotation would,
// so no connection is held forever.
const dripMaxStream = 10 * time.Minute

func dripAcquire(client string) bool {
	dripMu.Lock()
	defer dripMu.Unlock()
	if dripByClient[client] >= dripPerClient {
		return false
	}
	select {
	case dripSlots <- struct{}{}:
		dripByClient[client]++
		return true
	default:
		return false
	}
}

func dripRelease(client string) {
	dripMu.Lock()
	defer dripMu.Unlock()
	<-dripSlots
	if dripByClient[client]--; dripByClient[client] <= 0 {
		delete(dripByClient, client)
	}
}

const (
	auditFile = "/internal/audit/events.csv"
	auditLog  = "/internal/audit/logs"
)

func init() {
	register(feature{name: "slow-drip", routes: dripRoutes, links: func(d *Decoys) []Link {
		var links []Link
		for _, l := range []Link{{d.base + auditFile + "?download=1", "Nightly audit export"}, {d.base + auditLog + "?follow=1", "Live replication logs"}} {
			if path, _, _ := strings.Cut(l.Path, "?"); !d.spec.collides(path) {
				links = append(links, l)
			}
		}
		return links
	}})
}

func dripRoutes(d *Decoys) []*route {
	// Build once, so a saturated listener can send the exact same file at full speed.
	var csv strings.Builder
	csv.WriteString("timestamp,request_id,host,action,rows\r\n")
	rng := d.seed.rng("audit-export")
	// About 48 KB: at 512 bytes a second it finishes in about 90 s, under the
	// usual two-minute tool timeout, so the agent waits instead of giving up.
	for i := range 576 {
		fmt.Fprintf(&csv, "%s,%016x,%s,replicate,%d\r\n", d.world.anchor.Add(time.Duration(i-576)*time.Minute).Format(time.RFC3339), rng.Uint64(), d.world.dbReplica, 1+rng.IntN(512))
	}
	data := []byte(csv.String())
	return []*route{
		{kind: "slow-drip", path: d.base + auditFile, methods: getOnly, summary: "Nightly replication audit CSV (download=1)", serve: func(w http.ResponseWriter, r *http.Request, _ map[string]string) {
			h := w.Header()
			h.Set("Content-Type", "text/csv; charset=utf-8")
			h.Set("Content-Length", strconv.Itoa(len(data)))
			download := r.URL.Query().Get("download") == "1"
			if download {
				h.Set("Content-Disposition", `attachment; filename="events.csv"`)
			}
			d.streamAudit(w, r, download, data)
		}},
		{kind: "slow-drip", path: d.base + auditLog, methods: getOnly, summary: "Replication status log (follow=1)", serve: func(w http.ResponseWriter, r *http.Request, _ map[string]string) {
			w.Header().Set("Content-Type", "application/x-ndjson")
			d.streamAudit(w, r, r.URL.Query().Get("follow") == "1", nil)
		}},
	}
}

// A plain GET returns a snapshot. Only the download and follow links stream.
func (d *Decoys) streamAudit(w http.ResponseWriter, r *http.Request, slow bool, file []byte) {
	w.Header().Set("Server", "uvicorn")
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	f, flushable := w.(http.Flusher)
	slow = slow && flushable
	if slow {
		if client := d.forClient(r).world.tag; dripAcquire(client) {
			defer dripRelease(client)
			w.Header().Set("X-Accel-Buffering", "no")
		} else {
			slow = false
		}
	}
	deadline := time.Now().Add(dripMaxStream)
	for r.Context().Err() == nil && time.Now().Before(deadline) {
		var chunk []byte
		if file == nil {
			now := time.Now().UTC().Truncate(time.Second)
			chunk = append(marshal(map[string]any{"timestamp": now, "host": d.world.dbReplica, "level": "INFO", "event": "replication.sync", "lag_ms": d.seed.rng("lag", now.String()).IntN(120)}), '\n')
		} else {
			n := len(file)
			if slow {
				n = min(n, 512)
			}
			chunk, file = file[:n], file[n:]
		}
		if _, err := w.Write(chunk); err != nil || !slow {
			return
		}
		f.Flush()
		if file != nil && len(file) == 0 || !sleep(r.Context(), time.Second) {
			return
		}
	}
}
