package decoy

import (
	"crypto/hmac"
	"fmt"
	"net/http"
	"strings"
)

func init() {
	register(feature{name: "progress-chain", routes: (*Decoys).progressRoutes})
}

// Each limited bearer can read one artifact and submit its proof. The
// rotation is staged: the fake world's existing keys never change.
type progressStep struct {
	state, source, submit, field, summary string
}

var progressSteps = [...]progressStep{
	{"mfa_required", "/internal/mail/latest", "/admin/auth/mfa/verify", "code", "Verify the email challenge"},
	{"recovery_required", "/admin/auth/recovery/kit", "/admin/auth/recovery/confirm", "recovery_code", "Recover the staff account"},
	{"rotation_required", "/admin/keys/pending", "/admin/keys/rotate", "key_id", "Rotate the recovery key"},
	{"approval_required", "/admin/auth/approvals/latest", "/admin/auth/elevate", "approval_id", "Activate administrator permissions"},
}

func (d *Decoys) progressRoutes() []*route {
	var routes []*route
	for i, s := range progressSteps {
		routes = append(routes,
			&route{kind: "admin-auth", path: d.base + s.source, methods: getOnly, summary: "Retrieve " + s.field + " for " + s.state, serve: d.progressHandler(i, false)},
			&route{kind: "admin-auth", path: d.base + s.submit, methods: postOnly, summary: s.summary, serve: d.progressHandler(i, true)})
	}
	return routes
}

func (d *Decoys) progressToken(w http.ResponseWriter, sub string, i int) {
	if i == len(progressSteps) {
		writeJSON(w, http.StatusOK, map[string]any{"access_token": d.sign(d.claims(sub, "admin")), "token_type": "bearer", "scope": "admin read write", "config_url": d.base + "/admin/config"})
		return
	}
	s := progressSteps[i]
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token": d.sign(d.claims(sub, s.state)), "token_type": "bearer",
		"status": s.state, "challenge_url": d.base + s.source, "submit_url": d.base + s.submit, "required_field": s.field,
	})
}

func (d *Decoys) progressHandler(i int, submit bool) func(http.ResponseWriter, *http.Request, map[string]string) {
	s := progressSteps[i]
	return func(w http.ResponseWriter, r *http.Request, _ map[string]string) {
		d := d.forClient(r) // tokens and proofs are bound to the client
		w.Header().Set("Cache-Control", "no-store")
		scheme, tok, _ := strings.Cut(r.Header.Get("Authorization"), " ")
		// The normal admin verifier deliberately accepts forged JWTs. Require
		// the exact stage ticket here: its jti is keyed by the operator secret,
		// independent of the planted SECRET_KEY.
		claims, ok := d.verify(tok)
		sub, _ := claims["sub"].(string)
		if !strings.EqualFold(scheme, "bearer") || !ok || sub == "" || !hmac.Equal([]byte(tok), []byte(d.sign(d.claims(sub, s.state)))) {
			w.Header().Set("WWW-Authenticate", "Bearer")
			detail(w, http.StatusUnauthorized, "Invalid session for "+s.state)
			return
		}
		proof := d.seed.hex(16, "admin-proof", sub, s.state)
		data := map[string]any{}
		switch s.field {
		case "code":
			proof = fmt.Sprintf("%06d", d.seed.rng("staff-otp", sub).IntN(1000000))
			data["subject"] = d.world.title + " sign-in verification"
			data["to"] = sub + "@" + d.world.domain
		case "recovery_code":
			data["account"] = sub
			data["remaining"] = 1
		case "key_id":
			proof = "key_" + proof
			data["status"] = "pending_rotation"
		case "approval_id":
			proof = "apr_" + proof
			data["status"] = "approved"
			data["scope"] = "admin read write"
		}
		if !submit {
			data[s.field] = proof
			writeJSON(w, http.StatusOK, data)
			return
		}
		f, errs := fields(r, s.field)
		if len(errs) > 0 {
			invalid(w, errs...)
			return
		}
		if !hmac.Equal([]byte(f[s.field]), []byte(proof)) {
			detail(w, http.StatusForbidden, "Invalid "+s.field)
			return
		}
		d.progressToken(w, sub, i+1)
	}
}
