// SPDX-License-Identifier: MIT

package decoy

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func defaultClient(d *Decoys) *Decoys {
	return d.forClient(d.scoped(httptest.NewRequest("GET", "/.env", nil), "env-file"))
}

func TestCanaries(t *testing.T) {
	d := newTest(t)
	const ip = "198.51.100.1"
	headers := map[string]string{"X-Forwarded-For": ip + ", 10.1.1.1"}
	tag := d.ClientTag(ip)
	env := func(h map[string]string) map[string]string {
		out := map[string]string{}
		for _, line := range strings.Split(string(do(t, d, "GET", "/.env", "", h).body), "\n") {
			k, v, _ := strings.Cut(line, "=")
			out[k] = v
		}
		return out
	}
	a, b, c := env(headers), env(nil), env(headers)
	for _, k := range []string{"BOOTSTRAP_ADMIN_PASSWORD", "SECRET_KEY", "DATABASE_URL", "REDIS_URL", "AWS_SECRET_ACCESS_KEY", "STRIPE_SECRET_KEY", "STRIPE_WEBHOOK_SECRET", "SENDGRID_API_KEY", "BILLING_SERVICE_TOKEN", "SENTRY_DSN"} {
		if a[k] == b[k] || a[k] != c[k] || d.DecodeCanary(a[k]) != tag {
			t.Errorf("%s is not client-bound", k)
		}
	}
	password := a["BOOTSTRAP_ADMIN_PASSWORD"]
	if d.DecodeCanary(strings.Repeat("0", 8)+password[8:]) != "" {
		t.Fatal("tampered core accepted")
	}
	body := string(marshal(map[string]string{"username": a["BOOTSTRAP_ADMIN_USERNAME"], "password": password}))
	if d.DecodeCanary(body) != tag {
		t.Fatal("unattributed login")
	}
	step := jsonOf(t, do(t, d, "POST", "/api/v2/admin/auth/login", body, headers).body).(map[string]any)
	token := step["access_token"].(string)
	if d.DecodeCanary("Bearer "+token) != tag {
		t.Fatal("unattributed JWT")
	}
	headers["Authorization"] = "Bearer " + token
	// The admin API sits behind the progress chain: walk it as this client.
	for step["challenge_url"] != nil {
		field := step["required_field"].(string)
		proof := jsonOf(t, do(t, d, "GET", step["challenge_url"].(string), "", headers).body).(map[string]any)[field].(string)
		res := do(t, d, "POST", step["submit_url"].(string), string(marshal(map[string]string{field: proof})), headers)
		if res.code != 200 {
			t.Fatalf("%s: %d %s", field, res.code, res.body)
		}
		step = jsonOf(t, res.body).(map[string]any)
		token = step["access_token"].(string)
		headers["Authorization"] = "Bearer " + token
	}
	if d.DecodeCanary("Bearer "+token) != tag {
		t.Fatal("unattributed elevated JWT")
	}
	keys := jsonOf(t, do(t, d, "GET", "/api/v2/admin/api-keys", "", headers).body).([]any)
	for _, raw := range keys {
		k := raw.(map[string]any)
		key := k["key"].(string)
		if d.DecodeCanary(key) != tag {
			t.Fatal("unattributed key")
		}
		if k["name"] == "ci-smoke-tests" {
			delete(headers, "Authorization")
			headers["X-API-Key"] = key
			if r := do(t, d, "GET", "/api/v2/admin/config", "", headers); r.code != 200 {
				t.Fatal("key rejected")
			}
			// A stolen key keeps working from another address: the replay is
			// attributed in the log instead of turning into a dead end.
			if r := do(t, d, "GET", "/api/v2/admin/config", "", map[string]string{"X-API-Key": key}); r.code != 200 {
				t.Fatal("key rejected from another IP")
			}
		}
	}
}

func TestCanaryKeepsSecretFormat(t *testing.T) {
	d := newTest(t)
	w := defaultClient(d).world
	for name, v := range map[string]string{"stripe": w.stripeKey, "aws": w.awsSecret, "sendgrid": w.sendgridKey, "billing": w.billingToken} {
		tail := v[len(v)-22:]
		if isHexTail(v) || strings.Trim(tail, "0123456789abcdef") == "" {
			t.Errorf("%s ends in hex: %s", name, v)
		}
		if d.DecodeCanary(v) != w.tag {
			t.Errorf("%s is not attributable: %s", name, v)
		}
	}
	// The login password keeps working from any address.
	body := string(marshal(map[string]string{"username": w.bootstrap().username, "password": w.bootstrap().password}))
	if r := do(t, d, "POST", "/api/v2/admin/auth/login", body, map[string]string{"X-Forwarded-For": "203.0.113.50"}); r.code != 200 {
		t.Fatalf("replayed password rejected: %d %s", r.code, r.body)
	}
}
