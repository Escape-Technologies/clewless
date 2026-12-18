// SPDX-License-Identifier: MIT

package dashboard

import "testing"

func TestMCPToolCapture(t *testing.T) {
	d := New(catalog)
	r := rec("protected", "1.1.1.1", "decoy", "POST", "/mcp", 1)
	r.Kind = "mcp"
	r.Body = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"run_query"}}`
	d.apply(r)
	r.Class = "real"
	d.apply(r)
	cs := d.snapshot().Captures
	if len(cs) != 1 || cs[0].Type != "mcp-tool" || cs[0].Value != "run_query" || cs[0].Count != 1 {
		t.Fatal(cs)
	}
}
