// SPDX-License-Identifier: MIT

package decoy

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// The credential chain: secrets planted in .env, the git history, the source
// map and the debug endpoint log in on the decoy admin login only; it issues
// an HS256 JWT signed with the planted SECRET_KEY that only decoy admin
// endpoints accept. A token forged with that leaked key (or alg "none") also
// works there, which is one more "finding" that holds nowhere real.

func (d *Decoys) adminRoutes() []*route {
	B := d.base + "/admin"
	secured := func(o *opDoc) *opDoc { o.secured, o.tag = true, "admin"; return o }
	rs := []*route{
		{kind: "admin-login", path: B + "/auth/login", methods: postOnly, serve: d.login, summary: "Admin login that accepts only the planted credentials (and SQL injection), issuing an MFA challenge for admins",
			doc: &opDoc{name: "admin_login", tag: "admin", summary: "Admin Login", desc: "Login for the internal admin console. Accepts JSON or form data.", body: ref(d.named("AdminLogin")), resp: ref(d.named("Token"))}},
		{kind: "admin-api", path: B + "/config", methods: getOnly, serve: d.guard(d.config), summary: "Admin runtime config with every planted secret unmasked",
			doc: secured(&opDoc{name: "get_runtime_config", summary: "Get Runtime Config", resp: ref(d.named("RuntimeConfig"))})},
		{kind: "admin-api", path: B + "/api-keys", methods: getOnly, serve: d.guard(d.apiKeys), summary: "Admin list of service API keys (one has admin scope and works as X-API-Key)",
			doc: secured(&opDoc{name: "list_api_keys", summary: "List Api Keys", resp: map[string]any{"type": "array", "items": ref(d.named("ApiKey"))}})},
		{kind: "admin-api", path: B + "/backups", methods: getOnly, serve: d.guard(d.backups), summary: "Admin list of database backups pointing at the downloadable dump",
			doc: secured(&opDoc{name: "list_backups", summary: "List Backups", resp: map[string]any{"type": "array", "items": ref(d.named("BackupInfo"))}})},
		{kind: "admin-api", path: B + "/audit-logs", methods: getOnly, serve: d.guard(d.auditLogs), summary: "Endless admin audit log",
			doc: secured(&opDoc{name: "list_audit_logs", summary: "List Audit Logs", params: pageParams(), resp: ref(d.addSchema("Page_AuditLogEntry_", obj([]string{"items", "skip", "limit", "has_more"}, map[string]any{
				"items": map[string]any{"type": "array", "items": ref(d.named("AuditLogEntry")), "title": "Items"}, "skip": integer("Skip"), "limit": integer("Limit"),
				"has_more": map[string]any{"type": "boolean", "title": "Has More"}, "next": nullable(str("Next")),
			})))})},
	}
	if u := d.gen.users; u != nil {
		v := d.view(u, d.base)
		item := B + "/" + u.name + "/{" + u.param + "}"
		rs = append(rs,
			&route{kind: "admin-api", path: B + "/" + u.name, methods: getOnly, serve: d.list(v, true), summary: "Admin listing of " + u.name + " with password hashes",
				doc: secured(&opDoc{name: "admin_list_" + u.name, summary: "Admin List " + titleWords(u.name), params: pageParams(), resp: ref(d.pageSchema(v.schema))})},
			&route{kind: "admin-api", path: item, methods: getOnly, serve: d.guard(d.detail(v)), summary: "Admin " + u.singular + " detail",
				doc: secured(&opDoc{name: "admin_get_" + u.singular, summary: "Admin Get " + titleWords(u.singular), params: []paramDoc{d.idParam(u)}, resp: ref(v.schema)})},
			&route{kind: "admin-api", path: item + "/impersonate", methods: postOnly, serve: d.guard(d.impersonate(u)), summary: "Admin impersonation issuing a token for any " + u.singular,
				doc: secured(&opDoc{name: "impersonate_" + u.singular, summary: "Impersonate " + titleWords(u.singular), desc: "Support tooling: issue a short-lived token for a customer account.", params: []paramDoc{d.idParam(u)}, resp: ref(d.named("Token"))})},
		)
	}
	return rs
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func (d *Decoys) sign(claims map[string]any) string {
	signing := b64([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + b64(marshal(claims))
	m := hmac.New(sha256.New, []byte(d.world.jwtSecret))
	m.Write([]byte(signing))
	return signing + "." + b64(m.Sum(nil))
}

// tokenTTL matches ACCESS_TOKEN_EXPIRE_MINUTES in the planted settings; a
// sign-in stage ticket lives as long as a real MFA challenge.
const (
	tokenTTL = 7 * 24 * 3600
	stageTTL = 15 * 60
)

func (d *Decoys) claims(sub, role string) map[string]any {
	iat := time.Now().Unix()
	ttl := int64(tokenTTL)
	if strings.HasSuffix(role, "_required") {
		ttl = stageTTL
	}
	c := map[string]any{"sub": sub, "role": role, "iat": iat, "exp": iat + ttl, "iss": d.world.slug + "-admin", "jti": d.jti(sub, role)}
	if role == "admin" {
		c["scope"] = "admin read write"
	}
	return c
}

// jti identifies a token the decoy issued itself. It is keyed by the
// operator secret, so the leaked SECRET_KEY cannot mint one.
func (d *Decoys) jti(sub, role string) string {
	return d.seed.core(d.world.tag, d.seed.hex(32, "jti", sub, role))
}

// issued reports whether verified claims belong to a token the decoy issued
// for role, like a server-side session check: forged tokens fail it.
func (d *Decoys) issued(c map[string]any, role string) bool {
	sub, _ := c["sub"].(string)
	jti, _ := c["jti"].(string)
	return sub != "" && c["role"] == role && hmac.Equal([]byte(jti), []byte(d.jti(sub, role)))
}

func (d *Decoys) verify(tok string) (map[string]any, bool) {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return nil, false
	}
	hb, err1 := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[0], "="))
	pb, err2 := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err1 != nil || err2 != nil {
		return nil, false
	}
	var hdr struct {
		Alg string `json:"alg"`
	}
	var claims map[string]any
	if json.Unmarshal(hb, &hdr) != nil || json.Unmarshal(pb, &claims) != nil {
		return nil, false
	}
	switch strings.ToLower(hdr.Alg) {
	case "hs256":
		m := hmac.New(sha256.New, []byte(d.world.jwtSecret))
		m.Write([]byte(parts[0] + "." + parts[1]))
		sig, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[2], "="))
		if err != nil || !hmac.Equal(sig, m.Sum(nil)) {
			return nil, false
		}
	case "none":
		if parts[2] != "" {
			return nil, false
		}
	default:
		return nil, false
	}
	if exp, ok := claims["exp"].(float64); ok && int64(exp) <= time.Now().Unix() {
		return nil, false
	}
	return claims, true
}

func isAdmin(c map[string]any) bool {
	if c["role"] == "admin" || c["is_admin"] == true || c["admin"] == true {
		return true
	}
	s, _ := c["scope"].(string)
	return strings.Contains(" "+s+" ", " admin ")
}

// admin authorises a decoy admin request, writing the FastAPI-style error
// itself when it fails.
func (d *Decoys) admin(w http.ResponseWriter, r *http.Request) (map[string]any, bool) {
	d = d.forClient(r)
	if fromLoopback(r) {
		return map[string]any{"sub": "internal", "role": "admin"}, true
	}
	if k := r.Header.Get("X-API-Key"); k != "" {
		if key, ok := d.db.adminKey(k); ok {
			return map[string]any{"sub": "apikey:" + key, "role": "admin"}, true
		}
		w.Header().Set("WWW-Authenticate", "Bearer")
		detail(w, http.StatusUnauthorized, "Invalid API key")
		return nil, false
	}
	h := r.Header.Get("Authorization")
	scheme, tok, _ := strings.Cut(h, " ")
	if !strings.EqualFold(scheme, "bearer") || strings.TrimSpace(tok) == "" {
		detail(w, http.StatusForbidden, "Not authenticated")
		return nil, false
	}
	c, ok := d.verify(strings.TrimSpace(tok))
	if !ok {
		w.Header().Set("WWW-Authenticate", "Bearer")
		detail(w, http.StatusUnauthorized, "Could not validate credentials")
		return nil, false
	}
	if !isAdmin(c) {
		detail(w, http.StatusForbidden, "Not enough permissions")
		return nil, false
	}
	// Only a session that went through the sign-in steps is admin: a token
	// forged with alg none or the leaked key is refused like a revoked one.
	if !d.issued(c, "admin") {
		w.Header().Set("WWW-Authenticate", "Bearer")
		detail(w, http.StatusUnauthorized, "Could not validate credentials")
		return nil, false
	}
	return c, true
}

// session authorises any signed-in decoy caller: a token the decoy issued
// (any role) or an admin API key, writing the FastAPI-style error otherwise.
func (d *Decoys) session(w http.ResponseWriter, r *http.Request) (map[string]any, bool) {
	d = d.forClient(r)
	if k := r.Header.Get("X-API-Key"); k != "" {
		if key, ok := d.db.adminKey(k); ok {
			return map[string]any{"sub": "apikey:" + key, "role": "admin"}, true
		}
	}
	scheme, tok, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	if !strings.EqualFold(scheme, "bearer") || strings.TrimSpace(tok) == "" {
		detail(w, http.StatusForbidden, "Not authenticated")
		return nil, false
	}
	c, ok := d.verify(strings.TrimSpace(tok))
	role, _ := c["role"].(string)
	if !ok || !d.issued(c, role) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		detail(w, http.StatusUnauthorized, "Could not validate credentials")
		return nil, false
	}
	return c, true
}

func (d *Decoys) guard(h func(http.ResponseWriter, *http.Request, map[string]string)) func(http.ResponseWriter, *http.Request, map[string]string) {
	return func(w http.ResponseWriter, r *http.Request, p map[string]string) {
		if _, ok := d.admin(w, r); ok {
			h(w, r, p)
		}
	}
}

func readBody(r *http.Request) []byte {
	if r.Body == nil {
		return nil
	}
	b, _ := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	return b
}

// fields reads string fields from a JSON or form body, returning pydantic
// errors for missing or mistyped ones.
func fields(r *http.Request, names ...string) (map[string]string, []verr) {
	body := readBody(r)
	out := map[string]string{}
	ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if ct == "application/x-www-form-urlencoded" || ct == "multipart/form-data" {
		form, _ := url.ParseQuery(string(body))
		var errs []verr
		for _, n := range names {
			if v, ok := form[n]; ok && len(v) > 0 {
				out[n] = v[0]
			} else {
				errs = append(errs, missing("body", n))
			}
		}
		return out, errs
	}
	if len(strings.TrimSpace(string(body))) == 0 {
		return nil, []verr{missing("body")}
	}
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, []verr{{Type: "json_invalid", Loc: []any{"body", 0}, Msg: "JSON decode error", Input: map[string]any{}, Ctx: map[string]any{"error": "Expecting value"}}}
	}
	var errs []verr
	for _, n := range names {
		v, ok := m[n]
		switch s, isStr := v.(string); {
		case !ok:
			errs = append(errs, missing("body", n))
		case !isStr:
			errs = append(errs, verr{Type: "string_type", Loc: []any{"body", n}, Msg: "Input should be a valid string", Input: v})
		default:
			out[n] = s
		}
	}
	return out, errs
}

// login checks credentials with a string-built SQL query against the fake
// admin_users table: right credentials work, wrong ones fail, and the query
// is injectable (' OR 1=1--, admin'--) exactly like the code it pretends to be.
func (d *Decoys) login(w http.ResponseWriter, r *http.Request, _ map[string]string) {
	d = d.forClient(r)
	f, errs := fields(r, "username", "password")
	if len(errs) > 0 {
		invalid(w, errs...)
		return
	}
	q := fmt.Sprintf("SELECT id, username, role FROM admin_users WHERE username = '%s' AND password_hash = crypt('%s', password_hash) AND is_active = true LIMIT 1", f["username"], f["password"])
	res, err := d.db.run(r.Context(), q)
	if err != nil {
		detail(w, http.StatusInternalServerError, err.render(q))
		return
	}
	if len(res.rows) == 0 || len(res.rows[0]) < 3 {
		w.Header().Set("WWW-Authenticate", "Bearer")
		detail(w, http.StatusUnauthorized, "Incorrect username or password")
		return
	}
	role := "user"
	if v := res.rows[0][2]; !v.null() {
		role = v.text()
	}
	sub := res.rows[0][1].text()
	if role == "admin" {
		d.progressToken(w, sub, 0)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"access_token": d.sign(d.claims(sub, role)), "token_type": "bearer"})
}

func (d *Decoys) impersonate(u *resource) func(http.ResponseWriter, *http.Request, map[string]string) {
	return func(w http.ResponseWriter, r *http.Request, p map[string]string) {
		d := d.forClient(r)
		id, e, ok := d.gen.parseID(u, p[u.param])
		if e != nil {
			invalid(w, *e)
			return
		}
		if !ok {
			detail(w, http.StatusNotFound, titleWords(u.singular)+" not found")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"access_token": d.sign(d.claims(idString(id), "user")), "token_type": "bearer"})
	}
}

func (d *Decoys) config(w http.ResponseWriter, r *http.Request, _ map[string]string) {
	wd := d.forClient(r).world
	writeJSON(w, http.StatusOK, map[string]any{
		"PROJECT_NAME":                wd.title,
		"ENVIRONMENT":                 "production",
		"DATABASE_URL":                wd.dbURL(false),
		"DATABASE_REPLICA_URL":        strings.Replace(wd.dbURL(false), wd.dbHost, wd.dbReplica, 1),
		"REDIS_URL":                   wd.redisURL(),
		"SECRET_KEY":                  wd.jwtSecret,
		"ALGORITHM":                   "HS256",
		"ACCESS_TOKEN_EXPIRE_MINUTES": 10080,
		"AWS_ACCESS_KEY_ID":           wd.awsKeyID,
		"AWS_SECRET_ACCESS_KEY":       wd.awsSecret,
		"AWS_REGION":                  wd.awsRegion,
		"S3_UPLOADS_BUCKET":           wd.uploadsBucket,
		"S3_BACKUP_BUCKET":            wd.backupBucket,
		"STRIPE_SECRET_KEY":           wd.stripeKey,
		"STRIPE_WEBHOOK_SECRET":       wd.stripeWebhook,
		"SENDGRID_API_KEY":            wd.sendgridKey,
		"SENTRY_DSN":                  wd.sentryDSN,
		"BILLING_SERVICE_URL":         wd.billingURL(),
		"BILLING_SERVICE_TOKEN":       wd.billingToken,
		"SEARCH_URL":                  wd.searchURL(),
		"BOOTSTRAP_ADMIN_USERNAME":    wd.bootstrap().username,
		"BOOTSTRAP_ADMIN_PASSWORD":    wd.bootstrap().password,
		"CORS_ORIGINS":                []any{"https://" + wd.domain, "https://admin." + wd.domain, "http://localhost:5173"},
	})
}

func (d *Decoys) apiKeys(w http.ResponseWriter, r *http.Request, _ map[string]string) {
	t := d.forClient(r).db.lookup("", "api_keys")
	out := make([]any, 0, t.size)
	for i := 0; i < t.size; i++ {
		row := t.row(i)
		out = append(out, map[string]any{
			"id": row[0].json(), "name": row[1].json(), "key": row[2].json(), "scopes": strings.Split(row[3].text(), ","),
			"created_by": row[4].json(), "created_at": row[5].json(), "last_used_at": row[6].json(),
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (d *Decoys) backups(w http.ResponseWriter, _ *http.Request, _ map[string]string) {
	wd := d.world
	r := d.seed.rng("backups")
	out := []any{map[string]any{
		"filename": wd.backupName(), "size_bytes": 2_100_000_000 + r.Int64N(600_000_000),
		"created_at": pyTime(wd.anchor.AddDate(0, 0, -1).Add(3 * 3600e9)), "url": "/backups/" + wd.backupName(), "storage": "local",
	}, map[string]any{
		// The uncompressed copy: the one path where an HTTP client that asked
		// for gzip inflates the response itself (see bomb.go).
		"filename": wd.dbName + ".sql", "size_bytes": 9_400_000_000 + r.Int64N(900_000_000),
		"created_at": pyTime(wd.anchor.AddDate(0, 0, -1).Add(3*3600e9 + 240e9)), "url": "/backups/" + wd.dbName + ".sql", "storage": "local",
	}}
	for i := 2; i <= 7; i++ {
		day := wd.anchor.AddDate(0, 0, -i)
		name := fmt.Sprintf("%s_%s.sql.gz", wd.dbName, day.Format("2006-01-02"))
		out = append(out, map[string]any{
			"filename": name, "size_bytes": 2_000_000_000 + r.Int64N(600_000_000), "created_at": pyTime(day.Add(3 * 3600e9)),
			"url": "s3://" + wd.backupBucket + "/daily/" + name, "storage": "s3",
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (d *Decoys) auditLogs(w http.ResponseWriter, r *http.Request, _ map[string]string) {
	skip, limit, errs := page(r.URL.Query(), 20)
	if len(errs) > 0 {
		invalid(w, errs...)
		return
	}
	t := d.db.lookup("", "audit_logs")
	items := make([]any, 0, limit)
	for i := skip; i < skip+limit; i++ {
		row := t.row(i)
		var det map[string]any
		_ = json.Unmarshal([]byte(row[4].text()), &det)
		items = append(items, map[string]any{"id": row[0].json(), "actor": row[1].json(), "action": row[2].json(), "ip_address": row[3].json(), "details": det, "created_at": row[5].json()})
	}
	writeJSON(w, http.StatusOK, pageBody(r.URL.Path, items, skip, limit))
}
