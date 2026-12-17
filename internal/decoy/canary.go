package decoy

import (
	"context"
	"crypto/aes"
	"crypto/hmac"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/url"
	"regexp"

	"github.com/Escape-Technologies/clewless/internal/client"
)

// ClientTag is the pseudonym logged alongside the original IP. No lookup
// table or IP bytes are embedded in a credential.
func (d *Decoys) ClientTag(ip string) string { return d.seed.hex(12, "client", ip) }

// A single encrypted block hides repeated tags across credentials. Its
// plaintext contains the client tag, a scope discriminator and a 48-bit MAC.
// It is evidence of possession only; never use it for authorization.
func (s seeder) core(tag, scope string) string {
	if tag == "" {
		return scope
	}
	b, _ := hex.DecodeString(tag + s.hex(8, "scope", scope))
	mac := s.sum("core", string(b))
	b = append(b, mac[:6]...)
	key := s.sum("canary-aes")
	c, _ := aes.NewCipher(key[:])
	c.Encrypt(b, b)
	return scope[:max(0, len(scope)-32)] + hex.EncodeToString(b)
}

var candidates = regexp.MustCompile(`[a-f0-9]{32,}\b`)
var jwtPayload = regexp.MustCompile(`eyJ[\w-]+\.(eyJ[\w-]+)\.`)

// DecodeCanary returns the first authenticated origin tag, including in
// JWT payloads or form fields. Bound scans even for arbitrary input.
func (d *Decoys) DecodeCanary(raw string) string {
	raw = raw[:min(len(raw), 4096)]
	if v, err := url.QueryUnescape(raw); err == nil {
		raw = v
	}
	for _, m := range jwtPayload.FindAllStringSubmatch(raw, 4) {
		if p, err := base64.RawURLEncoding.DecodeString(m[1]); err == nil {
			raw += " " + string(p)
		}
	}
	key := d.seed.sum("canary-aes")
	c, _ := aes.NewCipher(key[:])
	for _, v := range candidates.FindAllString(raw, 32) {
		b, _ := hex.DecodeString(v[len(v)-32:])
		c.Decrypt(b, b)
		mac := d.seed.sum("core", string(b[:10]))
		if hmac.Equal(mac[:6], b[10:]) {
			return hex.EncodeToString(b[:6])
		}
	}
	return ""
}

type viewKey struct{}

// Handlers are bound to the shared Decoys at startup. Scope only mutable
// copies to this request, including the SQL tables that close over secrets.
func (d *Decoys) forClient(r *http.Request) *Decoys {
	if v, ok := r.Context().Value(viewKey{}).(*Decoys); ok {
		return v
	}
	return d
}

func (d *Decoys) scoped(r *http.Request, kind string) *http.Request {
	tag := d.ClientTag(client.IP(r))
	w, g := *d.world, *d.gen
	w.accounts = append([]account(nil), w.accounts...)
	w.tag = tag
	g.w = &w
	for _, p := range []*string{&w.dbPassword, &w.accounts[1].password, &w.accounts[2].password,
		&w.redisPassword, &w.jwtSecret, &w.awsSecret, &w.stripeKey, &w.stripeWebhook,
		&w.sendgridKey, &w.billingToken, &w.imdsSecret, &w.imdsToken} {
		*p = d.seed.core(tag, *p)
	}
	w.sentryDSN = "https://" + d.seed.core(tag, w.sentryDSN[8:40]) + w.sentryDSN[len("https://")+32:]
	for _, p := range []*string{&w.awsKeyID, &w.imdsKeyID} {
		*p = (*p)[:4] + randStr(d.seed.rng("key-id", tag, *p), 16, upper32)
	}
	v := &Decoys{
		seed: d.seed, spec: d.spec, gen: &g, world: &w, base: d.base,
		script: d.script, routes: d.routes, repo: d.repo, db: d.db,
		opt: d.opt, lures: d.lures, extra: d.extra,
	}
	switch kind {
	case "admin-login", "admin-api", "db-backup", "sqli", "ssrf", "export", "internal-api":
		v.db = newDatabase(v)
	}
	return r.WithContext(context.WithValue(r.Context(), viewKey{}, v))
}
