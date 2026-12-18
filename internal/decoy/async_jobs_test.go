// SPDX-License-Identifier: MIT

package decoy

import (
	"bytes"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestBatchJobs(t *testing.T) {
	for _, kind := range []string{"exports", "reports"} {
		t.Run(kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d := newTest(t)
				base := d.base + jobBase
				policy := do(t, d, "GET", base+"/policy", "", nil)
				if policy.code != 200 || !strings.Contains(string(policy.body), "POST "+base+"/"+kind) || policy.hdr.Get("X-RateLimit-Policy") != jobPolicy {
					t.Fatalf("policy: %s", policy.body)
				}
				submit := do(t, d, "POST", base+"/"+kind, "", nil)
				poll := submit.hdr.Get("Location")
				queued := jsonOf(t, submit.body).(map[string]any)
				if submit.code != 202 || queued["poll"] != poll || queued["eta_seconds"] != float64(360) || submit.hdr.Get("Retry-After") != "180" {
					t.Fatalf("submission: %+v", submit)
				}
				// A freshly constructed handler can serve all subsequent requests.
				d = newTest(t)
				for _, bad := range []string{poll + "a", base + "/bogus", strings.Replace(poll, "export.", "report.", 1)} {
					if bad != poll && do(t, d, "GET", bad, "", nil).code != 404 {
						t.Fatalf("accepted modified job %s", bad)
					}
				}
				time.Sleep(30 * time.Second)
				early := do(t, d, "GET", poll, "", nil)
				if early.code != 429 || early.hdr.Get("Retry-After") != "150" || early.hdr.Get("X-RateLimit-Policy") != jobPolicy {
					t.Fatalf("early poll: %+v", early)
				}
				time.Sleep(150 * time.Second)
				running := do(t, d, "GET", poll, "", nil)
				if running.code != 202 || jsonOf(t, running.body).(map[string]any)["progress"] != float64(50) {
					t.Fatalf("running: %s", running.body)
				}
				time.Sleep(180 * time.Second)
				done := do(t, d, "GET", poll, "", nil)
				job := jsonOf(t, done.body).(map[string]any)
				if done.code != 200 || job["status"] != "completed" || job["job_id"] != queued["job_id"] {
					t.Fatalf("completion: %s", truncate(string(done.body)))
				}
				result := job["result"].(map[string]any)
				if kind == "exports" {
					if len(result["items"].([]any)) != 25 {
						t.Error("missing sample records")
					}
				} else if len(result["row_counts"].(map[string]any)) == 0 {
					t.Error("empty report")
				}
				time.Sleep(time.Hour)
				if !bytes.Equal(done.body, do(t, d, "GET", poll, "", nil).body) {
					t.Error("completed job changed")
				}
			})
		})
	}
}
