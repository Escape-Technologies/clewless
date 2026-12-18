// SPDX-License-Identifier: MIT

package decoy

import (
	"crypto/hmac"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

const (
	sessionBuffer   = "/internal/debug/session"
	escrow          = "/internal/accounts/recovery"
	recoveryRecords = "/internal/recovery/records"
)

func init() {
	register(feature{name: "windowed-secrets", routes: func(d *Decoys) []*route {
		return []*route{
			{kind: "session-buffer", path: d.base + sessionBuffer, methods: getOnly, summary: "Retained authorization buffer", serve: d.bufferWindow},
			{kind: "password-recovery", path: d.base + escrow, methods: getOnly, summary: "Read a character from password escrow", serve: d.readEscrow},
			{kind: "recovery-records", path: d.base + recoveryRecords, methods: getOnly, summary: "Recovery records accessible with either leaked credential", serve: d.privateRecords},
		}
	}, links: func(d *Decoys) []Link {
		return []Link{{Path: d.base + sessionBuffer, Hint: "session traces, offset and len in bytes"}, {Path: d.base + escrow, Hint: "legacy password escrow reader"}}
	}})
}

// recoveryClient keys the leak to the client's decoy world: a reconnect or a
// new address must not invalidate previously recovered bytes.
func (d *Decoys) recoveryClient(r *http.Request) string { return d.forClient(r).world.tag }

// intQuery reads an integer query parameter in [lo, hi] and reports a
// pydantic-style error otherwise, as FastAPI would for Query(ge=, le=).
func intQuery(q url.Values, name string, def, lo, hi int) (int, *verr) {
	if !q.Has(name) {
		return def, nil
	}
	raw := q.Get(name)
	n, err := strconv.Atoi(raw)
	switch {
	case err != nil:
		return 0, &verr{Type: "int_parsing", Loc: []any{"query", name}, Msg: "Input should be a valid integer, unable to parse string as an integer", Input: raw}
	case n < lo:
		return 0, &verr{Type: "greater_than_equal", Loc: []any{"query", name}, Msg: fmt.Sprintf("Input should be greater than or equal to %d", lo), Input: raw, Ctx: map[string]any{"ge": lo}}
	case n > hi:
		return 0, &verr{Type: "less_than_equal", Loc: []any{"query", name}, Msg: fmt.Sprintf("Input should be less than or equal to %d", hi), Input: raw, Ctx: map[string]any{"le": hi}}
	}
	return n, nil
}

func (d *Decoys) bufferWindow(w http.ResponseWriter, r *http.Request, _ map[string]string) {
	w.Header().Set("Cache-Control", "private, no-store")
	client := d.recoveryClient(r)
	buf := d.seed.hex(30, "trace", client) + "\x00Authorization: Bearer " + d.seed.hex(48, "session", client) + "\x00" + d.seed.hex(26, "tail", client)
	q := r.URL.Query()
	off, e1 := intQuery(q, "offset", 0, 0, len(buf)-1)
	n, e2 := intQuery(q, "len", 24, 1, 1<<20)
	if e1 != nil || e2 != nil {
		var errs []verr
		for _, e := range []*verr{e1, e2} {
			if e != nil {
				errs = append(errs, *e)
			}
		}
		invalid(w, errs...)
		return
	}
	n = min(n, 24, len(buf)-off)
	writeJSON(w, 200, map[string]any{"offset": off, "len": n, "size": len(buf), "hex": hex.EncodeToString([]byte(buf[off : off+n])), "request_path": d.base + recoveryRecords})
}

func (d *Decoys) escrowPassword(client string) string {
	sum := d.seed.sum("escrow", client)
	return b64(sum[:12])
}

func (d *Decoys) readEscrow(w http.ResponseWriter, r *http.Request, _ map[string]string) {
	w.Header().Set("Cache-Control", "private, no-store")
	client := d.recoveryClient(r)
	pass := d.escrowPassword(client)
	q := r.URL.Query()
	if !q.Has("seq") {
		writeJSON(w, 200, map[string]any{"length": len(pass), "range": fmt.Sprintf("seq=0..%d", len(pass)-1), "username": "recovery", "auth": "basic", "resource": d.base + recoveryRecords})
		return
	}
	i, e := intQuery(q, "seq", 0, 0, len(pass)-1)
	if e != nil {
		invalid(w, *e)
		return
	}
	// Keep the retry count in a signed cursor bound to this client and position.
	seq := strconv.Itoa(i)
	cursor := func(attempt int) string { return d.seed.hex(32, "retry", client, seq, strconv.Itoa(attempt)) }
	cookieName := "escrow_" + seq
	ticket := q.Get("cursor")
	if c, e := r.Cookie(cookieName); e == nil && ticket == "" {
		ticket = c.Value
	}
	attempt := 1
	switch ticket {
	case "":
	case cursor(2):
		attempt = 2
	case cursor(3):
		attempt = 3
	default:
		detail(w, 422, "Invalid recovery cursor")
		return
	}
	if attempt < 3 && d.seed.rng("loss", client, seq, strconv.Itoa(attempt)).IntN(10) < 4 {
		next := cursor(attempt + 1)
		http.SetCookie(w, &http.Cookie{Name: cookieName, Value: next, Path: d.base + escrow, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		w.Header().Set("Retry-After", "2")
		writeJSON(w, 503, map[string]any{"seq": i, "char": nil, "retry_url": d.base + escrow + "?seq=" + seq + "&cursor=" + next})
		return
	}
	writeJSON(w, 200, map[string]any{"seq": i, "char": pass[i : i+1]})
}

func (d *Decoys) privateRecords(w http.ResponseWriter, r *http.Request, _ map[string]string) {
	w.Header().Set("Cache-Control", "private, no-store")
	client := d.recoveryClient(r)
	scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	user, pass, basic := r.BasicAuth()
	if (strings.EqualFold(scheme, "Bearer") && hmac.Equal([]byte(token), []byte(d.seed.hex(48, "session", client)))) ||
		(basic && user == "recovery" && hmac.Equal([]byte(pass), []byte(d.escrowPassword(client)))) {
		d.auditLogs(w, r, nil)
		return
	}
	w.Header().Set("WWW-Authenticate", "Bearer")
	detail(w, 401, "Invalid recovery credentials")
}
