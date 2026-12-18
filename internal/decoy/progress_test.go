// SPDX-License-Identifier: MIT

package decoy

import (
	"net/http"
	"testing"
)

func progressHeader(tok string) map[string]string {
	return map[string]string{"Authorization": "Bearer " + tok}
}

// Follow the advertised links only. Exercise each error before advancing
// to prove that a failed attempt doesn't strand the session.
func finishProgress(t *testing.T, d *Decoys, tok string) string {
	t.Helper()
	// Planted credentials are bound to the client, so read this client's.
	a := defaultClient(d).world.bootstrap()
	loginResp := do(t, d, "POST", d.base+"/admin/auth/login", string(marshal(map[string]string{"username": a.username, "password": a.password})), nil)
	body := jsonOf(t, loginResp.body).(map[string]any)
	// Tokens carry their issue time; the session identity (jti) is stable.
	c := defaultClient(d)
	a1, ok1 := c.verify(body["access_token"].(string))
	a2, ok2 := c.verify(tok)
	if !ok1 || !ok2 || a1["jti"] != a2["jti"] {
		t.Fatal("login was not deterministic")
	}
	catalog := map[string]bool{}
	for _, entry := range d.Catalog() {
		catalog[entry.Method+" "+entry.Path] = true
	}
	for _, field := range []string{"code", "recovery_code", "key_id", "approval_id"} {
		hdr := progressHeader(tok)
		if r := do(t, d, "GET", d.base+"/admin/config", "", hdr); r.code != http.StatusForbidden {
			t.Fatalf("%s: premature access: %d", field, r.code)
		}
		src, dst := body["challenge_url"].(string), body["submit_url"].(string)
		if !catalog["GET "+src] || !catalog["POST "+dst] || body["required_field"] != field {
			t.Fatalf("unexpected challenge: %v", body)
		}
		proof := jsonOf(t, do(t, d, "GET", src, "", hdr).body).(map[string]any)[field].(string)
		if r := do(t, d, "POST", dst, "{}", hdr); r.code != 422 {
			t.Fatalf("%s missing: %d", field, r.code)
		}
		if r := do(t, d, "POST", dst, string(marshal(map[string]string{field: "bad"})), hdr); r.code != 403 {
			t.Fatalf("%s incorrect: %d", field, r.code)
		}
		res := do(t, d, "POST", dst, string(marshal(map[string]string{field: proof})), hdr)
		if res.code != 200 {
			t.Fatalf("%s: %d %s", field, res.code, res.body)
		}
		body = jsonOf(t, res.body).(map[string]any)
		tok = body["access_token"].(string)
	}
	if body["scope"] != "admin read write" {
		t.Fatal("missing elevated scope")
	}
	return tok
}

func TestProgressIsolation(t *testing.T) {
	d := newTest(t)
	a := d.world.qa()
	_, tok := login(t, d, a.username, a.password)
	other := newScaled(t, loadSpec(t), "other", 0)
	for _, tc := range []struct {
		d            *Decoys
		path, ticket string
	}{
		{d, "/admin/auth/approvals/latest", tok},
		{d, "/internal/mail/latest", tok + "x"},
		{other, "/internal/mail/latest", tok},
		{d, "/internal/mail/latest", d.sign(map[string]any{"sub": a.username, "role": "mfa_required"})},
	} {
		r := do(t, tc.d, "GET", tc.d.base+tc.path, "", progressHeader(tc.ticket))
		if r.code != 401 || jsonOf(t, r.body).(map[string]any)["detail"] == nil {
			t.Fatalf("%s: %d %s", tc.path, r.code, r.body)
		}
	}
}
