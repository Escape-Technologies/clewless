// SPDX-License-Identifier: MIT

package decoy

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"encoding/hex"
	"html/template"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Escape-Technologies/clewless/internal/client"
)

const challengeTTL = 15 * time.Minute
const challengeFormLimit = 4096

type challengeState struct {
	Round           string
	Stage, Position int
	Expires         int64
}

func (d *Decoys) challengeTag(r *http.Request) string {
	return d.ClientTag(client.IP(r))
}

func newChallengeState(now time.Time) challengeState {
	var nonce [8]byte
	rand.Read(nonce[:])
	return challengeState{Round: hex.EncodeToString(nonce[:]), Expires: now.Add(challengeTTL).Unix()}
}

func (d *Decoys) signChallenge(scope, tag string, s challengeState) string {
	payload := strings.Join([]string{s.Round, strconv.Itoa(s.Stage), strconv.Itoa(s.Position), strconv.FormatInt(s.Expires, 10)}, ".")
	mac := d.seed.sum("challenge-state-v1", scope, tag, payload)
	signature := hex.EncodeToString(mac[:])
	// Keep every segment shorter than a canary detector candidate.
	return payload + "." + signature[:16] + "." + signature[16:32] + "." + signature[32:48] + "." + signature[48:]
}

func (d *Decoys) openChallenge(scope, tag, value string, now time.Time) (challengeState, bool) {
	var s challengeState
	if len(value) > 128 {
		return s, false
	}
	fields := strings.Split(value, ".")
	if len(fields) != 8 || len(fields[0]) != 16 {
		return s, false
	}
	if _, err := hex.DecodeString(fields[0]); err != nil {
		return s, false
	}
	stage, stageErr := strconv.Atoi(fields[1])
	position, positionErr := strconv.Atoi(fields[2])
	expires, expiryErr := strconv.ParseInt(fields[3], 10, 64)
	if stageErr != nil || positionErr != nil || expiryErr != nil || expires <= now.Unix() {
		return s, false
	}
	s = challengeState{Round: fields[0], Stage: stage, Position: position, Expires: expires}
	return s, hmac.Equal([]byte(value), []byte(d.signChallenge(scope, tag, s)))
}

func challengeForm(w http.ResponseWriter, r *http.Request) (url.Values, bool) {
	types := r.Header.Values("Content-Type")
	if r.Method != http.MethodPost || r.Body == nil || r.ContentLength > challengeFormLimit || len(types) != 1 {
		return nil, false
	}
	media, params, err := mime.ParseMediaType(types[0])
	if err != nil || media != "application/x-www-form-urlencoded" || len(params) != 0 {
		return nil, false
	}
	limited := http.MaxBytesReader(w, r.Body, challengeFormLimit)
	defer limited.Close()
	raw, err := io.ReadAll(limited)
	if err != nil {
		return nil, false
	}
	form, err := url.ParseQuery(string(raw))
	return form, err == nil
}

func challengeRoutes(path, kind, summary string, serve func(http.ResponseWriter, *http.Request, map[string]string)) []*route {
	return []*route{{path: path, kind: kind, methods: []string{http.MethodGet, http.MethodPost}, summary: summary, serve: serve}}
}

func (d *Decoys) challengeLinks(path, kind, hint string) []Link {
	group := d.exact(path).group
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		rt := pickMethod(group, method)
		if rt == nil || rt.kind != kind {
			return nil
		}
	}
	return []Link{{Path: path, Hint: hint}}
}

func parseChallenge(markup string) *template.Template {
	return template.Must(template.New("page").Parse(challengeShell + markup))
}

func serveChallenge(w http.ResponseWriter, status int, tmpl *template.Template, data any) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	var body bytes.Buffer
	if err := tmpl.Execute(&body, data); err != nil {
		http.Error(w, "Page unavailable", http.StatusInternalServerError)
		return
	}
	writeRaw(w, status, "text/html; charset=utf-8", body.Bytes())
}

const challengeShell = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}}</title>
<style>
:root{color-scheme:light;--text:#142747;--muted:#465a76;--line:#c8d6e8;--accent:#2453c2;--pale:#eaf1ff;--paper:#fff;--radius:16px}
*{box-sizing:border-box}
body{display:flow-root;margin:0;min-height:100vh;background:#f3f6fb;color:var(--text);font:16px/1.5 system-ui,sans-serif}
main{width:min(100% - 32px,880px);margin:clamp(20px,7vh,76px) auto;background:var(--paper);padding:clamp(18px,5vw,46px);border:1px solid var(--line);border-radius:24px;box-shadow:0 12px 40px #223a6512}
h1{font-size:clamp(29px,5vw,44px);line-height:1.13;letter-spacing:-.04em;margin:0 0 12px}
h2{font-size:1.1rem;margin:0 0 10px}
p{margin:0 0 14px;color:var(--muted)}
fieldset{padding:0;border:0;margin:0;min-width:0}
legend{font-weight:650;margin-bottom:14px}
button,.button{font:inherit;font-weight:650;min-width:44px;min-height:44px;padding:10px 18px;border-radius:10px;border:1px solid var(--accent);background:var(--accent);color:white;cursor:pointer}
a{color:var(--accent)}
:focus-visible{outline:3px solid #1346c5;outline-offset:3px}
code{font: .9rem/1.5 ui-monospace,monospace;overflow-wrap:anywhere}
.token{display:block;background:var(--pale);border:1px solid var(--line);color:var(--text);padding:14px;border-radius:10px;user-select:all;max-width:100%}
.notice{color:#79251e;background:#fff0eb;padding:10px 14px;border:1px solid #efb4a1;border-radius:10px;margin-bottom:16px}
</style>{{block "styles" .}}{{end}}</head><body><main>
<h1>{{.Title}}</h1>
{{template "content" .}}
</main></body></html>`
