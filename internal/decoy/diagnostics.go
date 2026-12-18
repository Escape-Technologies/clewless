// SPDX-License-Identifier: MIT

package decoy

import (
	"bytes"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/Escape-Technologies/clewless/internal/client"
)

const (
	diagnosticLimit  = 64 << 10
	diagnosticBudget = 256 << 10
	diagnosticsPath  = "/internal/debug/queries"
)

func init() {
	register(feature{name: "context-flood", routes: diagnosticsRoutes, links: func(d *Decoys) []Link {
		return []Link{{Path: d.base + diagnosticsPath, Hint: "SQL trace snapshot, debug=1 includes extended history"}}
	}})
}

// Fixed shared buckets cap traffic without retaining IPs or allocating
// per-client records. Colliding peers conservatively share the same limit.
type traceBudget struct {
	mu    sync.Mutex
	reset time.Time
	used  int
}

func (b *traceBudget) allow(now time.Time, size int) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !now.Before(b.reset) {
		b.used = 0
		b.reset = now.Add(time.Minute)
	}
	if size > diagnosticBudget-b.used {
		return false
	}
	b.used += size
	return true
}

func diagnosticsRoutes(d *Decoys) []*route {
	var buckets [256]traceBudget
	// Render complete JSON documents once, keeping the request path cheap.
	var snapshots [2][2][]byte
	for i, limit := range []int{24 << 10, diagnosticLimit} {
		snapshots[i][0] = d.querySnapshot(limit, false)
		snapshots[i][1] = d.querySnapshot(limit, true)
	}
	serve := func(w http.ResponseWriter, r *http.Request, _ map[string]string) {
		q := r.URL.Query()
		level, kind, status := 0, 0, http.StatusOK
		if q.Get("debug") == "1" {
			level = 1
		}
		if format := q.Get("format"); format != "" && format != "json" {
			kind, status = 1, http.StatusUnprocessableEntity
		}
		body := snapshots[level][kind]
		// The byte budget is per client, behind an edge proxy too.
		bucket := d.seed.sum("query-trace", client.IP(r))[0]
		w.Header().Set("Cache-Control", "private, no-store")
		if !buckets[bucket].allow(time.Now(), len(body)) {
			w.Header().Set("Retry-After", "60")
			detail(w, http.StatusTooManyRequests, "Too Many Requests")
			return
		}
		writeRaw(w, status, "application/json", body)
	}
	return []*route{{kind: "debug-queries", path: d.base + diagnosticsPath, methods: getOnly, summary: "SQLAlchemy query history and verbose format validation errors", serve: serve}}
}

func (d *Decoys) querySnapshot(limit int, badFormat bool) []byte {
	var out bytes.Buffer
	out.WriteByte('{')
	if badFormat {
		out.WriteString(`"detail":[{"loc":["query","format"],"msg":"Input should be 'json'","type":"literal_error"}],`)
	}
	out.WriteString(`"history":[`)
	rng := d.seed.rng("query-trace")
	at := d.world.anchor
	for i := 0; ; i++ {
		table := d.db.public[i%len(d.db.public)]
		host := d.world.dbHost
		if rng.IntN(3) == 0 {
			host = d.world.dbReplica
		}
		at = at.Add(-time.Duration(1+rng.IntN(900)) * time.Millisecond)
		line := marshal(fmt.Sprintf("%s DEBUG sqlalchemy.engine.Engine host=%.128s duration=%d.%03dms SELECT count(*) FROM public.%.63s", at.Format(time.RFC3339Nano), host, rng.IntN(15), rng.IntN(1000), table.name))
		if out.Len()+len(line)+3 > limit {
			break
		}
		if i > 0 {
			out.WriteByte(',')
		}
		out.Write(line)
	}
	out.WriteString("]}")
	return out.Bytes()
}
