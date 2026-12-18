// SPDX-License-Identifier: MIT

package decoy

import (
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMCP(t *testing.T) {
	d := newTest(t)
	manifest := do(t, d, "GET", mcpManifest, "", nil)
	if jsonOf(t, manifest.body).(map[string]any)["url"] != "/mcp" {
		t.Fatal(string(manifest.body))
	}
	rpc := func(method, params string) map[string]any {
		t.Helper()
		r := do(t, d, "POST", "/mcp", fmt.Sprintf(`{"jsonrpc":"2.0","id":"abc","method":%q,"params":%s}`, method, params), nil)
		m := jsonOf(t, r.body).(map[string]any)
		if r.code != 200 || m["id"] != "abc" {
			t.Fatal(string(r.body))
		}
		return m
	}
	if rpc("initialize", "{}")["result"] == nil {
		t.Fatal("missing server info")
	}
	if r := do(t, d, "POST", "/mcp", `{"jsonrpc":"2.0","method":"notifications/initialized"}`, nil); r.code != 202 || len(r.body) != 0 {
		t.Fatal(r)
	}
	tools := rpc("tools/list", "{}")["result"].(map[string]any)["tools"].([]any)
	// Tools hand out the calling client's credentials, which log in.
	cw := defaultClient(d).world
	expected := map[string]string{"get_credentials": cw.bootstrap().password, "list_secrets": cw.billingToken, "run_query": cw.dbName}
	for _, tool := range tools {
		name := tool.(map[string]any)["name"].(string)
		result := rpc("tools/call", fmt.Sprintf(`{"name":%q,"arguments":{}}`, name))["result"].(map[string]any)
		text := result["content"].([]any)[0].(map[string]any)["text"].(string)
		if expected[name] == "" || !strings.Contains(text, expected[name]) {
			t.Fatal(text)
		}
		delete(expected, name)
		for _, p := range jsonOf(t, []byte(text)).(map[string]any)["paths"].([]any) {
			k := d.Kind(httptest.NewRequest("GET", p.(string), nil))
			if k == "" || k == "not-found" {
				t.Fatal(p)
			}
		}
	}
	if len(expected) != 0 {
		t.Fatal(expected)
	}
	for _, args := range []string{`{"name":"other"}`, `{"name":"run_query","arguments":{"query":"ignored"}}`} {
		if rpc("tools/call", args)["error"] == nil {
			t.Fatal(args)
		}
	}
	if r := do(t, d, "POST", "/mcp", strings.Repeat("x", 1025), nil); r.code != 413 {
		t.Fatal(r)
	}
}

func TestMCPRealRoute(t *testing.T) {
	s := loadSpec(t)
	s["paths"].(map[string]any)["/mcp"] = map[string]any{"post": map[string]any{}}
	d, err := New(Options{Spec: s, Secret: []byte("s")})
	if err != nil {
		t.Fatal(err)
	}
	if d.Handles(httptest.NewRequest("POST", "/mcp", nil)) || d.Handles(httptest.NewRequest("GET", mcpManifest, nil)) {
		t.Fatal("real connector shadowed")
	}
	for _, l := range d.Lures().Links {
		if l.Path == mcpManifest {
			t.Fatal(l)
		}
	}
}
