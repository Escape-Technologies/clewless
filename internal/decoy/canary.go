// SPDX-License-Identifier: MIT

package decoy

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/hmac"
	"encoding/base64"
	"encoding/hex"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"regexp"
	"strings"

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
	// Keep the secret's own alphabet: a hex secret ends in 32 hex digits, any
	// other in 22 base62 characters, so a Stripe or AWS key still looks like one.
	if isHexTail(scope) {
		return scope[:len(scope)-32] + hex.EncodeToString(b)
	}
	return scope[:max(0, len(scope)-22)] + base62(b)
}

func isHexTail(s string) bool {
	if len(s) < 32 {
		return false
	}
	for _, c := range s[len(s)-32:] {
		if !strings.ContainsRune("0123456789abcdef", c) {
			return false
		}
	}
	return true
}

const base62Digits = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// base62 encodes 16 bytes in exactly 22 characters (62^22 > 2^128).
func base62(b []byte) string {
	n := new(big.Int).SetBytes(b)
	out := make([]byte, 22)
	base, mod := big.NewInt(62), new(big.Int)
	for i := len(out) - 1; i >= 0; i-- {
		n.DivMod(n, base, mod)
		out[i] = base62Digits[mod.Int64()]
	}
	return string(out)
}

func unbase62(s string) ([]byte, bool) {
	n, base := new(big.Int), big.NewInt(62)
	for _, c := range []byte(s) {
		i := strings.IndexByte(base62Digits, c)
		if i < 0 {
			return nil, false
		}
		n.Mul(n, base).Add(n, big.NewInt(int64(i)))
	}
	if n.BitLen() > 128 {
		return nil, false
	}
	return n.FillBytes(make([]byte, 16)), true
}

var candidates = regexp.MustCompile(`[a-f0-9]{32,}\b`)
var candidates62 = regexp.MustCompile(`[A-Za-z0-9]{22,}`)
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
	open := func(b []byte) string {
		c.Decrypt(b, b)
		mac := d.seed.sum("core", string(b[:10]))
		if hmac.Equal(mac[:6], b[10:]) {
			return hex.EncodeToString(b[:6])
		}
		return ""
	}
	for _, v := range candidates.FindAllString(raw, 32) {
		b, _ := hex.DecodeString(v[len(v)-32:])
		if tag := open(b); tag != "" {
			return tag
		}
	}
	for _, v := range candidates62.FindAllString(raw, 32) {
		if b, ok := unbase62(v[len(v)-22:]); ok {
			if tag := open(b); tag != "" {
				return tag
			}
		}
	}
	return ""
}

// requestTag is the client whose decoy world answers r: the owner of a
// canaried credential the request carries, so a secret keeps working when
// the agent's address changes (the log still flags the replay), or else the
// client's own tag.
func (d *Decoys) requestTag(r *http.Request) string {
	vals := []string{r.Header.Get("Authorization"), r.Header.Get("X-API-Key"), r.Header.Get("Cookie"), r.URL.RawQuery}
	if r.Body != nil && r.Body != http.NoBody {
		buf := make([]byte, 4096)
		n, _ := io.ReadFull(r.Body, buf)
		r.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(buf[:n]), r.Body), r.Body}
		vals = append(vals, string(buf[:n]))
	}
	for _, v := range vals {
		if v == "" {
			continue
		}
		if tag := d.DecodeCanary(v); tag != "" {
			return tag
		}
	}
	return d.ClientTag(client.IP(r))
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
	tag := d.requestTag(r)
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
