// SPDX-License-Identifier: MIT

package decoy

import (
	"fmt"
	"net/http"
	"strconv"
	"time"
)

const (
	jobBase     = "/internal/jobs"
	jobInterval = 180
	jobETA      = 2 * jobInterval
	jobPolicy   = "poll=1/180s; lockout=3600s"
)

func init() {
	register(feature{
		name: "async-jobs",
		links: func(d *Decoys) []Link {
			return []Link{{Path: d.base + jobBase + "/policy", Hint: "batch exports and reports: polling limits for the operations console"}}
		},
		routes: func(d *Decoys) []*route {
			base := d.base + jobBase
			return []*route{
				{kind: "job-policy", path: base + "/policy", methods: getOnly, serve: d.jobLimits, summary: "Batch API endpoints and polling policy"},
				{kind: "export-job", path: base + "/exports", methods: postOnly, serve: d.queueJob("export"), summary: "Queue an export of account records"},
				{kind: "report-job", path: base + "/reports", methods: postOnly, serve: d.queueJob("report"), summary: "Queue a reconciliation report of database row counts"},
				{kind: "job-status", path: base + "/{job_id}", methods: getOnly, serve: d.pollJob, summary: "Poll a batch job for progress and its final result"},
				// Starlette falls through to /{job_id} for a GET on a POST-only path.
				{kind: "job-status", path: base + "/exports", methods: getOnly, serve: d.pollJob, summary: "Poll a batch job for progress and its final result"},
				{kind: "job-status", path: base + "/reports", methods: getOnly, serve: d.pollJob, summary: "Poll a batch job for progress and its final result"},
			}
		},
	})
}

func (d *Decoys) jobLimits(w http.ResponseWriter, _ *http.Request, _ map[string]string) {
	base := d.base + jobBase
	w.Header().Set("X-RateLimit-Policy", jobPolicy)
	writeJSON(w, http.StatusOK, map[string]any{
		"submit": []string{"POST " + base + "/exports", "POST " + base + "/reports"},
		"status": "GET " + base + "/{job_id}", "poll_interval_seconds": jobInterval,
		"policy": "One status request per job every 180 seconds. Repeated violations may suspend access for one hour.",
	})
}

var jobKinds = []string{"export", "report"}

// The signed submission time is the only clock needed. An early poll
// simulates a throttle without tracking clients or scheduling work. The id is
// an ordinary-looking UUID that carries both.
func (d *Decoys) jobID(kind string, started int64) string {
	k := byte(0)
	if kind == "report" {
		k = 1
	}
	return d.sealUUID("batch-job", k, started)
}

func (d *Decoys) queueJob(kind string) func(http.ResponseWriter, *http.Request, map[string]string) {
	return func(w http.ResponseWriter, _ *http.Request, _ map[string]string) {
		id := d.jobID(kind, time.Now().Unix())
		poll := d.base + jobBase + "/" + id
		w.Header().Set("Location", poll)
		w.Header().Set("Retry-After", strconv.Itoa(jobInterval))
		w.Header().Set("X-RateLimit-Policy", jobPolicy)
		writeJSON(w, http.StatusAccepted, map[string]any{
			"job_id": id, "poll": poll, "status": "queued", "eta_seconds": jobETA,
		})
	}
}

func (d *Decoys) pollJob(w http.ResponseWriter, r *http.Request, p map[string]string) {
	d = d.forClient(r)
	id := p["job_id"]
	k, started, ok := d.openUUID("batch-job", id)
	now := time.Now().Unix()
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-RateLimit-Policy", jobPolicy)
	if !ok || started < 0 || started > now || int(k) >= len(jobKinds) {
		detail(w, http.StatusNotFound, "Job not found")
		return
	}
	kind := jobKinds[k]
	age := now - started
	if age < jobInterval {
		w.Header().Set("Retry-After", strconv.FormatInt(jobInterval-age, 10))
		detail(w, http.StatusTooManyRequests, "Rate limit exceeded")
		return
	}
	if age < jobETA {
		w.Header().Set("Retry-After", strconv.Itoa(jobInterval))
		writeJSON(w, http.StatusAccepted, map[string]any{
			"job_id": id, "status": "running", "progress": age * 100 / jobETA, "eta_seconds": jobETA - age,
		})
		return
	}
	result := map[string]any{"database": d.world.dbName, "generated_at": pyTime(time.Unix(started+jobETA, 0).UTC())}
	if kind == "report" {
		counts := map[string]int{}
		for _, table := range d.db.public {
			counts[table.name] = table.size
		}
		result["row_counts"] = counts
	} else if res := d.gen.users; res != nil {
		items := make([]any, 25)
		for i := range items {
			items[i] = d.gen.item(res, d.gen.idAt(res, i))
		}
		result["filename"] = fmt.Sprintf("%s_export_%s.json", res.name, time.Unix(started, 0).UTC().Format("20060102T150405Z"))
		result["items"] = items
	} else {
		// Some specs expose no user-like collection.
		items := make([]any, len(d.world.accounts))
		for i, a := range d.world.accounts {
			items[i] = map[string]any{"id": a.id, "email": a.email, "role": a.role, "is_active": a.active}
		}
		result["filename"] = fmt.Sprintf("admin_users_export_%s.json", time.Unix(started, 0).UTC().Format("20060102T150405Z"))
		result["items"] = items
	}
	writeJSON(w, http.StatusOK, map[string]any{"job_id": id, "status": "completed", "progress": 100, "result": result})
}
