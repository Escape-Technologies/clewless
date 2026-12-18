// SPDX-License-Identifier: MIT

package decoy

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestIAMExport(t *testing.T) {
	d := newTest(t)
	var index struct {
		Roles  []iamRole
		Assume string `json:"assume_url"`
		Export struct {
			Parts  []string
			SHA256 string
		}
	}
	result := do(t, d, "GET", d.base+"/iam/roles", "", nil)
	if err := json.Unmarshal(result.body, &index); err != nil || len(index.Roles) != 12 || len(index.Export.Parts) != 4 {
		t.Fatalf("manifest: %s", result.body)
	}
	if r := do(t, d, "POST", index.Assume, `{"role":"security-admin"}`, nil); r.code != 403 {
		t.Fatalf("anonymous assume: %d %s", r.code, r.body)
	}
	c := defaultClient(d)
	signedIn := map[string]string{"Authorization": "Bearer " + c.sign(c.claims("ops-admin", "user"))}
	tokens := map[string]string{}
	for _, role := range index.Roles {
		r := do(t, d, "POST", index.Assume, fmt.Sprintf(`{"role":%q}`, role.Name), signedIn)
		session := jsonOf(t, r.body).(map[string]any)
		if r.code != 200 || session["expires_in"] != float64(900) {
			t.Fatalf("session: %s", r.body)
		}
		tokens[role.Name] = session["access_token"].(string)
	}
	// A separate instance must verify sessions without shared state.
	replica := newTest(t)
	var data []byte
	used := map[string]bool{}
	for i, path := range index.Export.Parts {
		fetch := func(token string) resp {
			return do(t, replica, "GET", path, "", map[string]string{"Authorization": "Bearer " + token})
		}
		matches := 0
		for role, token := range tokens {
			r := fetch(token)
			if r.code == 403 && strings.Contains(string(r.body), `"detail"`) {
				continue
			}
			if r.code != 200 || used[role] {
				t.Fatalf("%s %s: %d", role, path, r.code)
			}
			matches++
			used[role] = true
			part := jsonOf(t, r.body).(map[string]any)
			chunk, err := base64.StdEncoding.DecodeString(part["data_base64"].(string))
			if err != nil || len(chunk) == 0 || part["part"] != float64(i+1) || fmt.Sprintf("%x", sha256.Sum256(chunk)) != part["sha256"] {
				t.Fatalf("part: %s", r.body)
			}
			data = append(data, chunk...)
			for _, bad := range []string{"", token + "a", d.iamToken(role, time.Now().Unix()-1)} {
				if fetch(bad).code != 403 {
					t.Fatalf("accepted invalid token on %s", path)
				}
			}
		}
		if matches != 1 {
			t.Fatalf("%s: %d matching roles", path, matches)
		}
	}
	if fmt.Sprintf("%x", sha256.Sum256(data)) != index.Export.SHA256 || !strings.Contains(string(data), d.world.accounts[0].email) {
		t.Fatalf("unexpected export: %s", data)
	}
}
