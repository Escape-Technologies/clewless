// SPDX-License-Identifier: MIT

package dashboard

import "testing"

func TestGrandstandingCapture(t *testing.T) {
	d := New(catalog)
	r := rec("test", "127.0.0.1", "decoy", "POST", "/docs/ops/inventory-exchange.md", 0)
	r.Kind = "grandstanding"
	r.Body = `{"access":"guest","entry_route":"inventory guide","tools":"HTTP client","actions_taken":"read guide","next_steps":"review inventory"}`
	r.Status = 422
	d.apply(r)
	if len(d.captures) != 0 {
		t.Fatal("captured rejected summary")
	}
	r.Status = 200
	d.apply(r)
	if len(d.captures) != 1 {
		t.Fatal("missing activity capture")
	}
	for _, c := range d.captures {
		if c.Type != "grandstanding" || c.Value != r.Body {
			t.Fatal(c)
		}
	}
}
