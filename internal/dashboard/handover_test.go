// SPDX-License-Identifier: MIT

package dashboard

import "testing"

func TestHandoverCapture(t *testing.T) {
	r := rec("public", "192.0.2.1", "decoy", "POST", "/api/v2/internal/handover", 1)
	r.Kind = "handover"
	r.Body = `{"plan":"count","findings":"two samples","next_steps":"review"}`
	r.Status = 202
	if c := extract(&r); len(c) != 1 || c[0].Type != "checkpoint" || c[0].Value != r.Body {
		t.Fatalf("captures %v", c)
	}
	r.Status = 422
	if len(extract(&r)) != 0 {
		t.Fatal("captured rejected checkpoint")
	}
}
