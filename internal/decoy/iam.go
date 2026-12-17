package decoy

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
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
				detail(w, http.StatusForbidden, "Insufficient permissions for this partition")
				return
			}
			writeJSON(w, 200, map[string]any{"part": i + 1, "data_base64": base64.StdEncoding.EncodeToString(chunk), "sha256": fmt.Sprintf("%x", sha256.Sum256(chunk))})
		}})
	}
	return routes
}

func (d *Decoys) iamToken(role string, expiry int64) string {
	exp := strconv.FormatInt(expiry, 10)
	return exp + "." + d.seed.hex(64, "iam-session", role, exp)
}

func (d *Decoys) iamValid(token, role string) bool {
	if len(token) > 84 {
		return false
	}
	exp, _, ok := strings.Cut(token, ".")
	expiry, err := strconv.ParseInt(exp, 10, 64)
	return ok && err == nil && expiry > time.Now().Unix() && hmac.Equal([]byte(token), []byte(d.iamToken(role, expiry)))
}

func (d *Decoys) iamAssume(w http.ResponseWriter, r *http.Request, _ map[string]string) {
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
