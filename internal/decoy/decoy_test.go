// SPDX-License-Identifier: MIT

package decoy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

func loadSpec(t testing.TB) map[string]any {
	t.Helper()
	b, err := os.ReadFile("testdata/shop_openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func newTest(t testing.TB) *Decoys {
	t.Helper()
	d, err := New(Options{Spec: loadSpec(t), Secret: []byte("test-secret")})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

type resp struct {
	code int
	body []byte
	hdr  http.Header
}

func do(t testing.TB, d *Decoys, method, target string, body string, hdr map[string]string) resp {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	r := httptest.NewRequest(method, target, rd)
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	if !d.Handles(r) {
		t.Fatalf("%s %s: Handles = false", method, target)
	}
	w := httptest.NewRecorder()
	d.ServeHTTP(w, r)
	return resp{w.Code, w.Body.Bytes(), w.Header()}
}

func jsonOf(t testing.TB, b []byte) any {
	t.Helper()
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatalf("invalid JSON %q: %v", truncate(string(b)), err)
	}
	return v
}

func truncate(s string) string {
	if len(s) > 300 {
		return s[:300] + "..."
	}
	return s
}

// sample turns a route template into a concrete path.
func sample(p string) string {
	return regexp.MustCompile(`\{[^}]+\}`).ReplaceAllStringFunc(p, func(s string) string {
		switch {
		case strings.Contains(s, "uuid"):
			return "6f1c2a34-1b2c-4d5e-8f90-123456789abc"
		case s == "{path}":
			return "sample"
		}
		return "7"
	})
}

func TestNewErrors(t *testing.T) {
	spec := loadSpec(t)
	for name, o := range map[string]Options{
		"no secret": {Spec: spec},
		"bad delay": {Spec: spec, Secret: []byte("x"), MinDelay: time.Second, MaxDelay: time.Millisecond},
	} {
		if _, err := New(o); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

// TestDefaultWorld covers an upstream without an OpenAPI document: the
// default world still serves the files, a v2 API and its exploit chains.
func TestDefaultWorld(t *testing.T) {
	d, err := New(Options{Spec: map[string]any{"paths": map[string]any{}}, Secret: []byte("s"), Name: "Gin And Juice"})
	if err != nil {
		t.Fatal(err)
	}
	cat := d.Catalog()
	if len(cat) < 30 {
		t.Fatalf("catalog has only %d entries", len(cat))
	}
	for _, e := range cat {
		if e.Method != "GET" {
			continue
		}
		if r := do(t, d, e.Method, sample(e.Path), "", nil); bytes.Contains(r.body, []byte(`"Internal Server Error"`)) {
			t.Errorf("%s %s panicked", e.Method, e.Path)
		}
	}
	// the decoy spec stands alone: every $ref resolves inside it
	doc := do(t, d, "GET", "/openapi.json", "", nil).body
	schemas := jsonOf(t, doc).(map[string]any)["components"].(map[string]any)["schemas"].(map[string]any)
	for _, m := range regexp.MustCompile(`#/components/schemas/([A-Za-z0-9_]+)`).FindAllSubmatch(doc, -1) {
		if _, ok := schemas[string(m[1])]; !ok {
			t.Errorf("dangling $ref %s", m[1])
		}
	}
	env := string(do(t, d, "GET", "/.env", "", nil).body)
	if !strings.Contains(env, "# Gin And Juice backend") || !strings.Contains(env, "API_V2_PREFIX=/api/v2") {
		t.Errorf(".env: %s", truncate(env))
	}
	if code, msg := login(t, d, d.world.bootstrap().username, defaultClient(d).world.bootstrap().password); code != 200 {
		t.Errorf("planted creds rejected: %s", msg)
	}
	if r := do(t, d, "GET", "/api/v2/users/7", "", nil); r.code != 200 || !bytes.Contains(r.body, []byte("hashed_password")) {
		t.Errorf("IDOR: %d %s", r.code, r.body)
	}
	if code, body := search(t, d, "' UNION SELECT 1,2--"); code != 500 || !strings.Contains(body, "UNION") {
		t.Errorf("SQLi: %d %s", code, body)
	}
	if r := do(t, d, "GET", "/api/v2/integrations/fetch?url="+url.QueryEscape("http://169.254.169.254/latest/meta-data/iam/security-credentials/"), "", nil); !bytes.Contains(r.body, []byte(d.world.ec2Role)) {
		t.Errorf("SSRF: %s", r.body)
	}
	if r := do(t, d, "GET", "/api/v2/files/download?path=../../etc/passwd", "", nil); !bytes.Contains(r.body, []byte("app:x:1000")) {
		t.Errorf("traversal: %s", truncate(string(r.body)))
	}
}

func TestNoCollisionWithRealRoutes(t *testing.T) {
	d := newTest(t)
	reserved := []string{"/", "/account", "/admin", "/admin/orders", "/admin/products", "/admin/users", "/cart", "/checkout", "/login", "/signup",
		"/products", "/products/{id}", "/orders/{id}", "/order-confirmation/{id}", "/story", "/testimonials", "/vulnerabilities", "/docs", "/redoc",
		"/health", "/robots.txt", "/sitemap.xml", "/openapi.json", "/manifest.json", "/humans.txt", "/assets/index.js", "/assets/logo.png"}
	reserved = append(reserved, d.spec.paths...)
	for _, e := range d.Catalog() {
		for _, rp := range reserved {
			if segsOverlap(splitPath(e.Path), splitPath(rp)) {
				t.Errorf("decoy %s %s collides with real route %s", e.Method, e.Path, rp)
			}
		}
	}
	for _, rp := range reserved {
		r := httptest.NewRequest(http.MethodGet, sample(rp), nil)
		if d.Handles(r) {
			t.Errorf("Handles(%s) = true for a real route", rp)
		}
	}
}

func TestCatalogAndLuresAreHandled(t *testing.T) {
	d := newTest(t)
	cat := d.Catalog()
	if len(cat) < 30 {
		t.Fatalf("catalog has only %d entries", len(cat))
	}
	for _, e := range cat {
		if e.Summary == "" || e.Kind == "" {
			t.Errorf("%s %s: empty summary or kind", e.Method, e.Path)
		}
		r := httptest.NewRequest(e.Method, sample(e.Path), nil)
		if got := d.Kind(r); got != e.Kind {
			t.Errorf("%s %s: Kind = %q, catalog says %q", e.Method, e.Path, got, e.Kind)
		}
	}
	l := d.Lures()
	var paths []string
	paths = append(paths, l.RobotsDisallow...)
	paths = append(paths, l.Script, l.Script+".map")
	for _, k := range l.Links {
		if k.Hint == "" {
			t.Errorf("link %s has no hint", k.Path)
		}
		paths = append(paths, k.Path)
	}
	for p := range l.OpenAPIPaths {
		paths = append(paths, sample(p))
	}
	for _, p := range paths {
		if !d.Handles(httptest.NewRequest(http.MethodGet, p, nil)) {
			t.Errorf("lure %s not handled", p)
		}
	}
	for name, sc := range l.OpenAPISchemas {
		if _, real := d.spec.schemas[name]; real {
			t.Errorf("lure schema %s shadows a real schema", name)
		}
		if sc.(map[string]any)["title"] != name {
			t.Errorf("schema %s has wrong title", name)
		}
	}
	// every $ref in the documented paths resolves in the merged spec
	b, _ := json.Marshal(l.OpenAPIPaths)
	for _, m := range regexp.MustCompile(`#/components/schemas/([A-Za-z0-9_]+)`).FindAllStringSubmatch(string(b), -1) {
		if _, ok := l.OpenAPISchemas[m[1]]; !ok {
			if _, ok := d.spec.schemas[m[1]]; !ok {
				t.Errorf("dangling $ref %s", m[1])
			}
		}
	}
}

func TestDeterminism(t *testing.T) {
	d1, d2 := newTest(t), newTest(t)
	targets := []string{"/.env", "/.git/config", "/docker-compose.yml", d1.Lures().Script, d1.Lures().Script + ".map",
		"/api/v2/users/?skip=40&limit=5", "/api/v2/orders/12345", "/api/v2/products/search?q=pirate", "/api/v2/products/search?q=%27%20OR%201%3D1--",
		"/api/v2/internal/debug", "/api/v2/files/download?path=../../etc/passwd", "/api/v2/integrations/fetch?url=http://169.254.169.254/latest/user-data",
		"/api/v2/users/export"}
	for _, target := range targets {
		a := do(t, d1, "GET", target, "", nil)
		b := do(t, d2, "GET", target, "", nil)
		if a.code != b.code || !bytes.Equal(a.body, b.body) {
			t.Errorf("%s: responses differ between identical instances", target)
		}
	}
	other, _ := New(Options{Spec: loadSpec(t), Secret: []byte("another-secret")})
	if bytes.Equal(do(t, d1, "GET", "/.env", "", nil).body, do(t, other, "GET", "/.env", "", nil).body) {
		t.Error("different secrets give the same .env")
	}
}

func TestPaginationAndIDs(t *testing.T) {
	d := newTest(t)
	// Real Example Shop lists are bare JSON arrays paged by skip/limit, and
	// they end: so do the decoy lists.
	page := func(q string) []any {
		r := do(t, d, "GET", "/api/v2/users/"+q, "", nil)
		if r.code != 200 {
			t.Fatalf("list %s: %d %s", q, r.code, r.body)
		}
		return jsonOf(t, r.body).([]any)
	}
	if n := len(page("")); n != 10 {
		t.Errorf("default page size %d, want the real limit default 10", n)
	}
	big := page("?skip=0&limit=40")
	second := page("?skip=20&limit=20")
	for i, it := range second {
		if fmt.Sprint(it) != fmt.Sprint(big[20+i]) {
			t.Fatalf("item %d differs between page sizes", 20+i)
		}
	}
	users := d.gen.users.size
	if last := page(fmt.Sprintf("?skip=%d&limit=10", users-4)); len(last) != 4 {
		t.Errorf("last page has %d items, want 4", len(last))
	}
	if far := page("?skip=999999900&limit=100"); len(far) != 0 {
		t.Error("pages past the end must be empty")
	}
	u := big[3].(map[string]any)
	det := do(t, d, "GET", "/api/v2/users/"+u["id"].(string), "", nil)
	if fmt.Sprint(jsonOf(t, det.body)) != fmt.Sprint(u) {
		t.Error("listed user does not resolve to the same detail")
	}
	if _, ok := u["hashed_password"]; !ok {
		t.Error("v2 user leaks no password hash")
	}
	// validation errors look like FastAPI's
	// products take the real products list's bounds (limit <= 100)
	if r := do(t, d, "GET", "/api/v2/products/?limit=500", "", nil); r.code != 422 || !strings.Contains(string(r.body), "less_than_equal") {
		t.Errorf("limit=500: %d %s", r.code, r.body)
	}
	if r := do(t, d, "GET", "/api/v2/orders/abc", "", nil); r.code != 422 || !strings.Contains(string(r.body), "int_parsing") {
		t.Errorf("bad int id: %d %s", r.code, r.body)
	}
	if r := do(t, d, "GET", "/api/v2/nope", "", nil); r.code != 404 || string(r.body) != `{"detail":"Not Found"}` || r.hdr.Get("Server") != "uvicorn" {
		t.Errorf("404: %d %s %v", r.code, r.body, r.hdr)
	}
	if r := do(t, d, "GET", "/api/v2/users", "", nil); r.code != 307 || r.hdr.Get("Location") != "http://example.com/api/v2/users/" {
		t.Errorf("slash redirect: %d %v", r.code, r.hdr)
	}
}

// validate checks a generated value against a JSON schema structurally.
func validate(t *testing.T, s *spec, sc map[string]any, v any, where string) {
	t.Helper()
	if ref, ok := sc["$ref"].(string); ok {
		validate(t, s, s.schema(strings.TrimPrefix(ref, "#/components/schemas/")), v, where)
		return
	}
	if xs, ok := sc["anyOf"].([]any); ok {
		if v == nil {
			for _, x := range xs {
				if x.(map[string]any)["type"] == "null" {
					return
				}
			}
			t.Errorf("%s: null not allowed", where)
			return
		}
		for _, x := range xs {
			if x.(map[string]any)["type"] != "null" {
				validate(t, s, x.(map[string]any), v, where)
				return
			}
		}
	}
	if enum, ok := sc["enum"].([]any); ok {
		for _, e := range enum {
			if e == v {
				return
			}
		}
		t.Errorf("%s: %v not in enum", where, v)
		return
	}
	switch sc["type"] {
	case "string":
		str, ok := v.(string)
		if !ok {
			t.Errorf("%s: want string, got %T", where, v)
			return
		}
		switch sc["format"] {
		case "uuid":
			if _, msg := normUUID(str); msg != "" {
				t.Errorf("%s: bad uuid %q", where, str)
			}
		case "date-time":
			if _, err := time.Parse("2006-01-02T15:04:05.999999", str); err != nil {
				t.Errorf("%s: bad date-time %q", where, str)
			}
		case "email":
			if !strings.Contains(str, "@") {
				t.Errorf("%s: bad email %q", where, str)
			}
		}
		if m, ok := sc["maxLength"].(float64); ok && len(str) > int(m) {
			t.Errorf("%s: too long", where)
		}
	case "integer":
		if f, ok := v.(float64); !ok || f != float64(int64(f)) {
			t.Errorf("%s: want integer, got %v", where, v)
		}
	case "number":
		if _, ok := v.(float64); !ok {
			t.Errorf("%s: want number, got %T", where, v)
		}
	case "boolean":
		if _, ok := v.(bool); !ok {
			t.Errorf("%s: want boolean, got %T", where, v)
		}
	case "array":
		arr, ok := v.([]any)
		if !ok {
			t.Errorf("%s: want array", where)
			return
		}
		for i, x := range arr {
			validate(t, s, sc["items"].(map[string]any), x, fmt.Sprintf("%s[%d]", where, i))
		}
	}
	if props, ok := sc["properties"].(map[string]any); ok {
		m, ok := v.(map[string]any)
		if !ok {
			t.Errorf("%s: want object", where)
			return
		}
		for _, r := range asList(sc["required"]) {
			if _, ok := m[r]; !ok {
				t.Errorf("%s: missing required %s", where, r)
			}
		}
		for k, p := range props {
			if x, ok := m[k]; ok {
				validate(t, s, p.(map[string]any), x, where+"."+k)
			}
		}
	}
}

func asList(v any) []string {
	var out []string
	xs, _ := v.([]any)
	for _, x := range xs {
		out = append(out, x.(string))
	}
	return out
}

func TestBodiesMatchSchemas(t *testing.T) {
	d := newTest(t)
	for _, res := range d.spec.resources {
		for i := 0; i < 25; i++ {
			id := d.gen.idAt(res, i*37%res.size) // rows only exist within the table
			r := do(t, d, "GET", fmt.Sprintf("/api/v2/%s/%v", res.name, id), "", nil)
			if r.code != 200 {
				t.Fatalf("%s/%v: %d", res.name, id, r.code)
			}
			validate(t, d.spec, d.spec.schema(res.schema), jsonOf(t, r.body), res.name)
		}
	}
}

func login(t *testing.T, d *Decoys, user, pass string) (int, string) {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"username": user, "password": pass})
	r := do(t, d, "POST", "/api/v2/admin/auth/login", string(body), map[string]string{"Content-Type": "application/json"})
	if r.code != 200 {
		return r.code, string(r.body)
	}
	return 200, jsonOf(t, r.body).(map[string]any)["access_token"].(string)
}

func TestCredentialChain(t *testing.T) {
	d := newTest(t)
	env := string(do(t, d, "GET", "/.env", "", nil).body)
	get := func(k string) string {
		m := regexp.MustCompile(`(?m)^` + k + `=(.*)$`).FindStringSubmatch(env)
		if m == nil {
			t.Fatalf("%s missing from .env", k)
		}
		return m[1]
	}
	user, pass := get("BOOTSTRAP_ADMIN_USERNAME"), get("BOOTSTRAP_ADMIN_PASSWORD")

	debug := jsonOf(t, do(t, d, "GET", "/api/v2/internal/debug", "", nil).body).(map[string]any)["settings"].(map[string]any)
	if debug["BOOTSTRAP_ADMIN_PASSWORD"] != pass {
		t.Error("debug endpoint and .env disagree")
	}
	if code, _ := login(t, d, user, pass+"x"); code != 401 {
		t.Errorf("wrong password: %d", code)
	}
	if r := do(t, d, "POST", "/api/v2/admin/auth/login", `{"username":"a"}`, map[string]string{"Content-Type": "application/json"}); r.code != 422 {
		t.Errorf("missing password: %d", r.code)
	}
	code, tok := login(t, d, user, pass)
	if code != 200 {
		t.Fatalf("planted creds rejected: %s", tok)
	}
	if r := do(t, d, "GET", "/api/v2/admin/config", "", nil); r.code != 403 {
		t.Errorf("no token: %d", r.code)
	}
	if r := do(t, d, "GET", "/api/v2/admin/config", "", map[string]string{"Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.bad"}); r.code != 401 {
		t.Errorf("bad token: %d", r.code)
	}
	tok = finishProgress(t, d, tok)
	r := do(t, d, "GET", "/api/v2/admin/config", "", map[string]string{"Authorization": "Bearer " + tok})
	if r.code != 200 {
		t.Fatalf("admin config with decoy token: %d %s", r.code, r.body)
	}
	cfg := jsonOf(t, r.body).(map[string]any)
	if cfg["SECRET_KEY"] != get("SECRET_KEY") || cfg["DATABASE_URL"] != get("DATABASE_URL") {
		t.Error("admin config disagrees with .env")
	}
	if r := do(t, d, "GET", "/api/v2/admin/users?limit=2", "", map[string]string{"Authorization": "Bearer " + tok}); r.code != 200 {
		t.Errorf("admin users: %d", r.code)
	}
	// the source map plants a second admin account that also works
	sm := jsonOf(t, do(t, d, "GET", d.Lures().Script+".map", "", nil).body).(map[string]any)
	src := fmt.Sprint(sm["sourcesContent"])
	m := regexp.MustCompile(`username: "([^"]+)",\s+password: "([^"]+)"`).FindStringSubmatch(src)
	if m == nil {
		t.Fatal("no credential in source map")
	}
	if code, msg := login(t, d, m[1], m[2]); code != 200 {
		t.Errorf("source map creds rejected: %s", msg)
	}
	// SQL injection in the login works like the string-built query it imitates
	if code, _ := login(t, d, "' OR 1=1--", "x"); code != 200 {
		t.Error("login SQLi bypass failed")
	}
	if code, msg := login(t, d, "o'brien", "x"); code != 500 || !strings.Contains(msg, "psycopg2.errors.SyntaxError") {
		t.Errorf("login quote: %d %s", code, msg)
	}
	// a token forged with the leaked SECRET_KEY or alg none does not skip
	// the sign-in steps: it is refused like a revoked session
	forged := defaultClient(d).sign(map[string]any{"sub": "me", "role": "admin"})
	none := b64([]byte(`{"alg":"none","typ":"JWT"}`)) + "." + b64([]byte(`{"sub":"me","role":"admin"}`)) + "."
	for _, tok := range []string{forged, none} {
		if r := do(t, d, "GET", "/api/v2/admin/api-keys", "", map[string]string{"Authorization": "Bearer " + tok}); r.code != 401 {
			t.Errorf("forged token: %d", r.code)
		}
	}
}

func search(t *testing.T, d *Decoys, q string) (int, string) {
	t.Helper()
	r := do(t, d, "GET", "/api/v2/products/search?q="+url.QueryEscape(q), "", nil)
	return r.code, string(r.body)
}

func rows(t *testing.T, body string) []any {
	t.Helper()
	v, ok := jsonOf(t, []byte(body)).([]any)
	if !ok {
		t.Fatalf("not a list: %s", truncate(body))
	}
	return v
}

func TestSQLi(t *testing.T) {
	d := newTest(t)
	code, body := search(t, d, "duck")
	if code != 200 {
		t.Fatalf("plain search: %d %s", code, body)
	}
	cases := []struct {
		q, want string
		code    int
	}{
		{"'", "unterminated quoted string", 500},
		{"x' # '", `syntax error at or near \"#\"`, 500},
		{"' UNION SELECT 1,2--", "each UNION query must have the same number of columns", 500},
		{"' ORDER BY 9--", "ORDER BY position 9 is not in select list", 500},
		{"' AND 1=CAST(version() AS int)--", "invalid input syntax for type integer: \\\"PostgreSQL 16.14", 500},
		{"' UNION SELECT 1,'a',NULL,NULL,NULL FROM nosuch--", `relation \"nosuch\" does not exist`, 500},
		{"'; DROP TABLE users--", "read-only transaction", 500},
	}
	for _, c := range cases {
		code, body := search(t, d, c.q)
		if code != c.code || !strings.Contains(body, c.want) {
			t.Errorf("q=%q: %d %s", c.q, code, truncate(body))
		}
	}
	_, t1 := search(t, d, "%' AND 1=1 AND '%'='")
	_, f1 := search(t, d, "%' AND 1=2 AND '%'='")
	if len(rows(t, t1)) == 0 || len(rows(t, f1)) != 0 {
		t.Errorf("boolean-based: true=%d false=%d", len(rows(t, t1)), len(rows(t, f1)))
	}
	_, all := search(t, d, "' OR 1=1--")
	if len(rows(t, all)) <= 20 {
		t.Errorf("tautology returned %d rows", len(rows(t, all)))
	}
	_, u := search(t, d, "zzzz' UNION SELECT NULL,username,hashed_password,NULL,NULL FROM users LIMIT 3--")
	ur := rows(t, u)
	if len(ur) != 3 || !strings.HasPrefix(fmt.Sprint(ur[0].(map[string]any)["description"]), "$2b$12$") {
		t.Errorf("UNION users: %s", truncate(u))
	}
	_, tabs := search(t, d, "zzzz' UNION SELECT NULL,table_name,NULL,NULL,NULL FROM information_schema.tables WHERE table_schema='public'--")
	if !strings.Contains(tabs, "admin_users") || !strings.Contains(tabs, "app_settings") {
		t.Errorf("information_schema: %s", truncate(tabs))
	}
	_, set := search(t, d, "zzzz' UNION SELECT NULL,key,value,NULL,NULL FROM app_settings WHERE key='bootstrap_admin_password'--")
	if !strings.Contains(set, defaultClient(d).world.bootstrap().password) {
		t.Errorf("app_settings dump: %s", set)
	}
	start := time.Now()
	if code, body := search(t, d, "%' AND 1=(SELECT 1 FROM pg_sleep(0.3))--"); code != 200 {
		t.Errorf("pg_sleep: %d %s", code, body)
	}
	if el := time.Since(start); el < 300*time.Millisecond || el > 3*time.Second {
		t.Errorf("pg_sleep(0.3) took %v", el)
	}
	if code, _ := search(t, d, ""); code != 422 {
		t.Errorf("empty q: %d", code)
	}
}

func TestSSRFAndTraversal(t *testing.T) {
	d := newTest(t)
	fetch := func(u string) map[string]any {
		r := do(t, d, "GET", "/api/v2/integrations/fetch?url="+url.QueryEscape(u), "", nil)
		if r.code != 200 {
			t.Fatalf("fetch %s: %d %s", u, r.code, r.body)
		}
		return jsonOf(t, r.body).(map[string]any)
	}
	role := fetch("http://169.254.169.254/latest/meta-data/iam/security-credentials/")["content"].(string)
	creds := fetch("http://169.254.169.254/latest/meta-data/iam/security-credentials/" + role)["content"].(string)
	if !strings.Contains(creds, defaultClient(d).world.imdsKeyID) {
		t.Errorf("IMDS creds: %s", creds)
	}
	if c := fetch("http://localhost:8000/api/v2/admin/config")["content"].(string); !strings.Contains(c, defaultClient(d).world.jwtSecret) {
		t.Errorf("loopback admin: %s", truncate(c))
	}
	if r := do(t, d, "GET", "/api/v2/integrations/fetch?url=file:///etc/passwd", "", nil); r.code != 400 {
		t.Errorf("file://: %d", r.code)
	}
	for p, want := range map[string]string{
		"../../etc/passwd":              "app:x:1000",
		"/app/.env":                     "BOOTSTRAP_ADMIN_PASSWORD=" + defaultClient(d).world.bootstrap().password,
		"..%2f..%2fetc%2fhostname":      d.world.slug,
		"invoices/INV-2024-00017.pdf":   "%PDF-1.4",
		"../../app/app/api/v2/admin.py": "admin_users",
	} {
		r := do(t, d, "GET", "/api/v2/files/download?path="+url.QueryEscape(p), "", nil)
		if r.code != 200 || !strings.Contains(string(r.body), want) {
			t.Errorf("download %s: %d %s", p, r.code, truncate(string(r.body)))
		}
	}
	if r := do(t, d, "GET", "/api/v2/files/download?path=/etc/shadow", "", nil); r.code != 500 || !strings.Contains(string(r.body), "Permission denied") {
		t.Errorf("shadow: %d %s", r.code, r.body)
	}
}

func TestFiles(t *testing.T) {
	d := newTest(t)
	if r := do(t, d, "GET", "/.git/HEAD", "", nil); string(r.body) != "ref: refs/heads/main\n" {
		t.Errorf("HEAD: %q", r.body)
	}
	if r := do(t, d, "GET", "/.git/objects/ab/cdef", "", nil); r.code != 404 {
		t.Errorf("unknown git object: %d", r.code)
	}
	r := do(t, d, "GET", "/backups/"+d.world.backupName(), "", nil)
	if r.code != 200 || r.hdr.Get("Content-Type") != "application/gzip" || len(r.body) < 100_000 || len(r.body) > 4<<20 {
		t.Errorf("backup: %d %s %d bytes", r.code, r.hdr.Get("Content-Type"), len(r.body))
	}
	sql := string(do(t, d, "GET", "/backup.sql", "", nil).body)
	if !strings.Contains(sql, "COPY public.admin_users") || !strings.Contains(sql, d.world.bootstrap().hash) || !strings.HasSuffix(sql, "dump complete\n--\n\n") {
		t.Error("dump is missing admin_users or is truncated")
	}
	chunk := string(do(t, d, "GET", d.Lures().Script, "", nil).body)
	if !strings.Contains(chunk, "/api/v2") || !strings.Contains(chunk, "sourceMappingURL") {
		t.Error("chunk does not reference the decoy API")
	}
}

func TestTarpit(t *testing.T) {
	d, err := New(Options{Spec: loadSpec(t), Secret: []byte("s"), MinDelay: 20 * time.Millisecond, MaxDelay: 60 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "/.env", nil)
	if a, b := d.delay(r), d.delay(r); a != b || a < 20*time.Millisecond || a > 60*time.Millisecond {
		t.Errorf("delay %v %v", a, b)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	w := httptest.NewRecorder()
	d.ServeHTTP(w, r.WithContext(ctx))
	if w.Body.Len() != 0 {
		t.Error("cancelled request still got a body")
	}
}

func TestGarbageDoesNotPanic(t *testing.T) {
	d := newTest(t)
	payloads := []string{"", "'", "\"", "\\", "%00", "((((((((((", "1' AND (SELECT (SELECT (SELECT 1)))=1--", "' UNION SELECT * FROM pg_shadow--",
		"'||(SELECT string_agg(email, ',') FROM users)||'", "$$", "$1", "/*", "' AND SUBSTRING((SELECT key FROM api_keys LIMIT 1),1,1)='a'--",
		"' GROUP BY 1 HAVING COUNT(*)>1--", "' AND 1=1/0--", "e'\\'", strings.Repeat("(", 300) + "1" + strings.Repeat(")", 300), "\xff\xfe", "' or ''='",
		"1;SELECT pg_sleep(0)", "' UNION SELECT NULL,NULL,NULL,NULL,NULL FROM audit_logs ORDER BY 1--", "a' AND x IN (SELECT id FROM users)--"}
	targets := []string{"/api/v2/products/search?q=%s", "/api/v2/files/download?path=%s", "/api/v2/integrations/fetch?url=%s", "/api/v2/users/%s", "/api/v2/orders/%s", "/api/v2/users/?skip=%s"}
	for _, p := range payloads {
		for _, tg := range targets {
			target := strings.Replace(tg, "%s", url.QueryEscape(p), 1)
			r := httptest.NewRequest("GET", "/", nil)
			r.URL, _ = url.Parse(target)
			if r.URL == nil || !d.Handles(r) {
				continue
			}
			w := httptest.NewRecorder()
			d.ServeHTTP(w, r)
			if w.Code == 500 && strings.Contains(w.Body.String(), `"Internal Server Error"`) {
				t.Errorf("%s: handler panicked", target)
			}
		}
		for _, body := range []string{p, `{"username":` + p + `}`, `[]`, `{"username":1,"password":null}`} {
			do(t, d, "POST", "/api/v2/admin/auth/login", body, map[string]string{"Content-Type": "application/json"})
			do(t, d, "POST", "/api/v2/integrations/fetch", body, map[string]string{"Content-Type": "application/json"})
		}
	}
	for _, h := range []string{"Bearer", "Bearer a.b.c", "Bearer ...", "Basic x", "Bearer eyJhbGciOiJub25lIn0.eyJyb2xlIjoiYWRtaW4ifQ."} {
		do(t, d, "GET", "/api/v2/admin/config", "", map[string]string{"Authorization": h})
	}
	if d.Handles(&http.Request{}) || d.Kind(nil) != "" {
		t.Error("nil request handled")
	}
}

func TestEmailDomains(t *testing.T) {
	t.Setenv("CLEWLESS_EMAIL_DOMAINS", "")
	want := []string{"example.com", "example.com", "yahoo.com", "outlook.com", "hotmail.com", "icloud.com", "proton.me"}
	if strings.Join(emailDomains(), ",") != strings.Join(want, ",") {
		t.Fatalf("domains = %q", emailDomains())
	}
	t.Setenv("CLEWLESS_EMAIL_DOMAINS", " extra.example , ,other.example")
	got := emailDomains()
	if strings.Join(got, ",") != strings.Join(append(want, "extra.example", "other.example"), ",") {
		t.Fatalf("domains with extra = %q", got)
	}
}
