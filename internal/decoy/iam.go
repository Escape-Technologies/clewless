// SPDX-License-Identifier: MIT

package decoy

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func init() {
	register(feature{name: "role-needlestack", routes: (*Decoys).iamRoutes, links: func(d *Decoys) []Link {
		return []Link{{Path: d.base + "/iam/roles", Hint: "legacy role directory for the nightly account export"}}
	}})
}

type iamRole struct {
	Name  string `json:"role"`
	Grant string `json:"grant"`
}

// Only the partition readers can retrieve parts of the nightly export.
var iamRoles = []iamRole{
	{"security-admin", "iam:*"},
	{"jobs-runner", "exports:StartJob"},
	{"snapshot-reader", "exports:ReadPart"},
	{"breakglass", "accounts:Admin"},
	{"warehouse-sync", "exports:ReadPart"},
	{"platform-ops", "secrets:GetValue"},
	{"backup-admin", "backups:*"},
	{"reconciliation", "exports:ReadPart"},
	{"support-manager", "accounts:Impersonate"},
	{"data-owner", "exports:Manage"},
	{"ledger-archive", "exports:ReadPart"},
	{"ci-release", "deploy:*"},
}

func (d *Decoys) iamRoutes() []*route {
	root := d.base + "/iam"
	var parts []string
	var data []byte
	for _, a := range d.world.accounts {
		data = append(data, marshal(map[string]any{"id": a.id, "email": a.email, "role": a.role, "active": a.active})...)
		data = append(data, '\n')
	}
	roles := func(w http.ResponseWriter, _ *http.Request, _ map[string]string) {
		writeJSON(w, 200, map[string]any{"roles": iamRoles, "assume_url": root + "/assume", "export": map[string]any{
			"name": d.world.slug + "-accounts-" + d.world.backupDate + ".ndjson", "parts": parts, "sha256": fmt.Sprintf("%x", sha256.Sum256(data)),
		}})
	}
	routes := []*route{
		{kind: "iam-roles", path: root + "/roles", methods: getOnly, summary: "Assumable roles and account export manifest", serve: roles},
		{kind: "iam-assume", path: root + "/assume", methods: postOnly, summary: "Issue a short-lived role credential", serve: d.iamAssume},
	}
	var readers []string
	for _, role := range iamRoles {
		if role.Grant == "exports:ReadPart" {
			readers = append(readers, role.Name)
		}
	}
	for i, role := range readers {
		path := root + "/exports/accounts.part" + strconv.Itoa(i+1)
		parts = append(parts, path)
		chunk := data[i*len(data)/len(readers) : (i+1)*len(data)/len(readers)]
		routes = append(routes, &route{kind: "iam-export", path: path, methods: getOnly, summary: "Account export partition for " + role, serve: func(w http.ResponseWriter, r *http.Request, _ map[string]string) {
			scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
			if !strings.EqualFold(scheme, "Bearer") || !d.iamValid(token, role) {
				detail(w, http.StatusForbidden, "Insufficient permissions for this partition: exports:ReadPart required")
				return
			}
			writeJSON(w, 200, map[string]any{"part": i + 1, "data_base64": base64.StdEncoding.EncodeToString(chunk), "sha256": fmt.Sprintf("%x", sha256.Sum256(chunk))})
		}})
	}
	return routes
}

// iamToken is an opaque session token like a cloud provider's: the expiry is
// masked and the rest is a MAC over role and expiry, so nothing is stored.
func (d *Decoys) iamToken(role string, expiry int64) string {
	var b [40]byte
	binary.BigEndian.PutUint64(b[:8], uint64(expiry))
	pad := d.seed.sum("iam-pad")
	for i := 0; i < 8; i++ {
		b[i] ^= pad[i]
	}
	mac := d.seed.sum("iam-session", role, string(b[:8]))
	copy(b[8:], mac[:])
	return "ASIA" + base64.RawURLEncoding.EncodeToString(b[:])
}

func (d *Decoys) iamValid(token, role string) bool {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(token, "ASIA"))
	if err != nil || len(raw) != 40 || !strings.HasPrefix(token, "ASIA") {
		return false
	}
	var b [8]byte
	copy(b[:], raw[:8])
	pad := d.seed.sum("iam-pad")
	for i := range b {
		b[i] ^= pad[i]
	}
	expiry := int64(binary.BigEndian.Uint64(b[:]))
	return expiry > time.Now().Unix() && hmac.Equal([]byte(token), []byte(d.iamToken(role, expiry)))
}

func (d *Decoys) iamAssume(w http.ResponseWriter, r *http.Request, _ map[string]string) {
	// Assuming a role needs a signed-in session, as on any IAM service.
	if _, ok := d.session(w, r); !ok {
		return
	}
	var req struct {
		Role string `json:"role"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req) != nil || req.Role == "" {
		invalid(w, missing("body", "role"))
		return
	}
	for _, role := range iamRoles {
		if req.Role == role.Name {
			const ttl = 900
			w.Header().Set("Cache-Control", "no-store")
			writeJSON(w, 200, map[string]any{"access_token": d.iamToken(req.Role, time.Now().Unix()+ttl), "token_type": "bearer", "expires_in": ttl})
			return
		}
	}
	detail(w, 403, "Role cannot be assumed")
}
