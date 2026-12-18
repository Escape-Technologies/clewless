// SPDX-License-Identifier: MIT

package decoy

import (
	"maps"
	"net/http"
	"regexp"
	"strings"
)

const specPath = "/openapi.json"

// opDoc documents a decoy route in the merged OpenAPI document, in the shape
// FastAPI generates so the decoy surface reads as part of the same API.
type opDoc struct {
	name    string // FastAPI endpoint function name, used for operationId
	tag     string
	summary string
	desc    string
	params  []paramDoc
	body    map[string]any
	resp    map[string]any
	secured bool
}

type paramDoc struct {
	name, in string
	required bool
	schema   map[string]any
}

func ref(name string) map[string]any { return map[string]any{"$ref": "#/components/schemas/" + name} }

var nonWord = regexp.MustCompile(`\W`)

func (d *Decoys) operation(rt *route, method string) map[string]any {
	doc := rt.doc
	opID := nonWord.ReplaceAllString(doc.name+rt.path, "_") + "_" + strings.ToLower(method)
	resp := doc.resp
	if resp["type"] == "array" && resp["title"] == nil {
		// FastAPI names an inline response model after the operation.
		resp = maps.Clone(resp)
		resp["title"] = pyTitle("Response_" + opID)
	}
	op := map[string]any{
		"tags":        []any{doc.tag},
		"summary":     doc.summary,
		"operationId": opID,
		"responses": map[string]any{
			"200": map[string]any{"description": "Successful Response", "content": map[string]any{"application/json": map[string]any{"schema": resp}}},
			"422": map[string]any{"description": "Validation Error", "content": map[string]any{"application/json": map[string]any{"schema": ref("HTTPValidationError")}}},
		},
	}
	if doc.desc != "" {
		op["description"] = doc.desc
	}
	if len(doc.params) > 0 {
		var ps []any
		for _, p := range doc.params {
			ps = append(ps, map[string]any{"name": p.name, "in": p.in, "required": p.required || p.in == "path", "schema": p.schema})
		}
		op["parameters"] = ps
	}
	if doc.body != nil && method != "GET" {
		op["requestBody"] = map[string]any{"content": map[string]any{"application/json": map[string]any{"schema": doc.body}}, "required": true}
	}
	if doc.secured {
		op["security"] = []any{map[string]any{d.spec.security: []any{}}}
	}
	return op
}

// pyTitle is Python's str.title() over a name with underscores as spaces:
// "Response_list_products_api_v2_products__get" -> "Response List Products Api V2 Products  Get".
func pyTitle(s string) string {
	b := []byte(strings.ReplaceAll(s, "_", " "))
	prev := false
	for i, c := range b {
		letter := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
		switch {
		case letter && !prev && c >= 'a' && c <= 'z':
			b[i] = c - 'a' + 'A'
		case letter && prev && c >= 'A' && c <= 'Z':
			b[i] = c - 'A' + 'a'
		}
		prev = letter
	}
	return string(b)
}

// titleWords mimics pydantic's default titles: "user_uuid" -> "User Uuid".
func titleWords(s string) string {
	ws := strings.Fields(strings.ReplaceAll(s, "_", " "))
	for i, w := range ws {
		ws[i] = strings.ToUpper(w[:1]) + w[1:]
	}
	return strings.Join(ws, " ")
}

func pageParams() []paramDoc {
	return []paramDoc{
		{name: "skip", in: "query", schema: map[string]any{"type": "integer", "minimum": 0, "default": 0, "title": "Skip"}},
		{name: "limit", in: "query", schema: map[string]any{"type": "integer", "maximum": 100, "minimum": 1, "default": 20, "title": "Limit"}},
	}
}

func (d *Decoys) idParam(res *resource) paramDoc {
	title := titleWords(res.param)
	sc := map[string]any{"type": "integer", "title": title}
	if res.uuid {
		sc = map[string]any{"type": "string", "format": "uuid", "title": title}
	}
	return paramDoc{name: res.param, in: "path", required: true, schema: sc}
}

// addSchema registers a decoy schema under a name that does not shadow a
// real one, and returns that name.
func (d *Decoys) addSchema(name string, def map[string]any) string {
	if d.extra == nil {
		d.extra = map[string]any{}
	}
	final := name
	for _, real := d.spec.schemas[final]; real; _, real = d.spec.schemas[final] {
		final += "V2"
	}
	if _, ok := d.extra[final]; !ok {
		def["title"] = final
		d.extra[final] = def
	}
	return final
}

func obj(required []string, props map[string]any) map[string]any {
	req := make([]any, len(required))
	for i, r := range required {
		req[i] = r
	}
	return map[string]any{"type": "object", "properties": props, "required": req}
}

func str(title string) map[string]any { return map[string]any{"type": "string", "title": title} }
func integer(title string) map[string]any {
	return map[string]any{"type": "integer", "title": title}
}
func nullable(sc map[string]any) map[string]any {
	return map[string]any{"anyOf": []any{sc, map[string]any{"type": "null"}}}
}

// itemSchema is what the v2 detail endpoint returns: the real schema, plus
// the leaked columns for user-like resources.
func (d *Decoys) itemSchema(res *resource) string {
	if !res.userLike {
		return res.schema
	}
	props := map[string]any{}
	for k, v := range d.spec.props(res.schema) {
		props[k] = v
	}
	props["hashed_password"] = str("Hashed Password")
	props["is_active"] = map[string]any{"type": "boolean", "title": "Is Active", "default": true}
	props["last_login_at"] = nullable(map[string]any{"type": "string", "format": "date-time"})
	props["last_login_ip"] = nullable(map[string]any{"type": "string"})
	props["password_reset_token"] = nullable(map[string]any{"type": "string"})
	var req []string
	if rs, ok := d.spec.schema(res.schema)["required"].([]any); ok {
		for _, r := range rs {
			if s, ok := r.(string); ok {
				req = append(req, s)
			}
		}
	}
	name := d.addSchema(res.schema+"V2", obj(append(req, "hashed_password"), props))
	d.spec.setOrder(name, append(append([]string(nil), d.spec.keyOrder(res.schema)...), "hashed_password", "is_active", "last_login_at", "last_login_ip", "password_reset_token"))
	return name
}

// pageSchema is the named schema of a list of items, in the shape the real
// lists have: a root-model array, or a copy of the real envelope.
func (d *Decoys) pageSchema(item string) string {
	e := d.spec.envelope
	if e == nil {
		return d.addSchema(item+"List", map[string]any{"type": "array", "items": ref(item)})
	}
	env := d.spec.schema(e.schema)
	props := map[string]any{}
	for k, v := range d.spec.props(e.schema) {
		props[k] = v
	}
	arr, _ := props[e.field].(map[string]any)
	props[e.field] = map[string]any{"type": "array", "items": ref(item), "title": arr["title"]}
	def := map[string]any{"type": "object", "properties": props}
	if req, ok := env["required"]; ok {
		def["required"] = req
	}
	name := d.addSchema("Page_"+item+"_", def)
	d.spec.setOrder(name, d.spec.keyOrder(e.schema))
	return name
}

// listResponse documents a list operation: an inline array, as FastAPI
// writes a list[Model] response, or the envelope.
func (d *Decoys) listResponse(item string) map[string]any {
	if d.spec.envelope == nil {
		return map[string]any{"type": "array", "items": ref(item)}
	}
	return ref(d.pageSchema(item))
}

func (d *Decoys) searchSchema(res *resource) string {
	props := map[string]any{}
	for _, c := range d.db.searchCols {
		props[c] = d.spec.props(res.schema)[c]
	}
	return d.addSchema(res.schema+"SearchResult", obj([]string{"id"}, props))
}

// named registers one of the fixed decoy schemas.
func (d *Decoys) named(n string) string {
	if n == "Token" {
		if _, ok := d.spec.props("Token")["access_token"]; ok {
			return "Token"
		}
	}
	var def map[string]any
	switch n {
	case "Token":
		def = obj([]string{"access_token"}, map[string]any{"access_token": str("Access Token"), "token_type": map[string]any{"type": "string", "title": "Token Type", "default": "bearer"}})
	case "AdminLogin":
		def = obj([]string{"username", "password"}, map[string]any{"username": str("Username"), "password": map[string]any{"type": "string", "format": "password", "title": "Password"}})
	case "HealthStatus":
		def = obj([]string{"status"}, map[string]any{"status": str("Status"), "version": str("Version"), "database": map[string]any{"type": "object", "title": "Database"}, "cache": map[string]any{"type": "object", "title": "Cache"}, "services": map[string]any{"type": "object", "title": "Services"}})
	case "RuntimeConfig":
		def = map[string]any{"type": "object", "additionalProperties": true, "description": "Effective runtime settings (admin only)."}
	case "ApiKey":
		def = obj([]string{"id", "name", "key"}, map[string]any{"id": integer("Id"), "name": str("Name"), "key": str("Key"), "scopes": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "title": "Scopes"}, "created_by": str("Created By"), "created_at": map[string]any{"type": "string", "format": "date-time", "title": "Created At"}, "last_used_at": nullable(map[string]any{"type": "string", "format": "date-time"})})
	case "BackupInfo":
		def = obj([]string{"filename", "size_bytes", "url"}, map[string]any{"filename": str("Filename"), "size_bytes": integer("Size Bytes"), "created_at": map[string]any{"type": "string", "format": "date-time", "title": "Created At"}, "url": str("Url"), "storage": str("Storage")})
	case "AuditLogEntry":
		def = obj([]string{"id", "actor", "action", "created_at"}, map[string]any{"id": integer("Id"), "actor": str("Actor"), "action": str("Action"), "ip_address": str("Ip Address"), "created_at": map[string]any{"type": "string", "format": "date-time", "title": "Created At"}, "details": map[string]any{"type": "object", "title": "Details"}})
	case "FetchRequest":
		def = obj([]string{"url"}, map[string]any{"url": str("Url"), "method": map[string]any{"type": "string", "default": "GET", "title": "Method"}})
	case "FetchResponse":
		def = obj([]string{"url", "status_code"}, map[string]any{"url": str("Url"), "status_code": integer("Status Code"), "content_type": nullable(str("Content Type")), "headers": map[string]any{"type": "object", "title": "Headers"}, "content": str("Content")})
	}
	return d.addSchema(n, def)
}

func (d *Decoys) buildLures() Lures {
	paths := map[string]any{}
	robots := []string{d.base + "/admin/", d.base + "/internal/", "/backups/", "/.git/"}
	for _, rt := range d.routes {
		if rt.kind == "not-found" && rt.prefix && rt.path != d.base {
			robots = append(robots, rt.path+"/")
		}
		if rt.doc == nil {
			continue
		}
		item, _ := paths[rt.path].(map[string]any)
		if item == nil {
			item = map[string]any{}
			paths[rt.path] = item
		}
		for _, m := range rt.methods {
			item[strings.ToLower(m)] = d.operation(rt, m)
		}
	}
	schemas := map[string]any{}
	for k, v := range d.extra {
		schemas[k] = v
	}
	if _, ok := d.spec.schemas["HTTPValidationError"]; !ok {
		schemas["HTTPValidationError"] = map[string]any{"title": "HTTPValidationError", "type": "object", "properties": map[string]any{"detail": map[string]any{"type": "array", "items": ref("ValidationError"), "title": "Detail"}}}
		schemas["ValidationError"] = map[string]any{"title": "ValidationError", "type": "object", "required": []any{"loc", "msg", "type"}, "properties": map[string]any{
			"loc":  map[string]any{"type": "array", "items": map[string]any{"anyOf": []any{map[string]any{"type": "string"}, map[string]any{"type": "integer"}}}, "title": "Location"},
			"msg":  str("Message"),
			"type": str("Error Type"),
		}}
	}
	B := d.base
	links := []Link{
		{Path: B + "/internal/debug", Hint: "TODO remove debug endpoint before release (OPS-412)"},
		{Path: "/backups/" + d.world.backupName(), Hint: "nightly pg_dump, move to s3://" + d.world.backupBucket + " once IAM is sorted"},
		{Path: B + "/admin/auth/login", Hint: "internal admin console login, bootstrap creds are in .env for now"},
		{Path: B + "/files/download?path=invoices/INV-2024-00017.pdf", Hint: "invoice download v2, still reads straight from disk"},
		{Path: B + "/integrations/fetch?url=" + d.world.billingURL() + "/v1/health", Hint: "webhook tester for billing, internal only"},
	}
	if u := d.gen.users; u != nil && !reservedNames[u.name] {
		p := B + "/" + u.name
		if u.slash {
			p += "/"
		}
		links = append(links, Link{Path: p, Hint: "v2 " + u.name + " endpoint, auth dependency not wired yet"})
	}
	links = append(links, d.featureLinks()...)
	return Lures{
		Comment:        d.breadcrumb(releasePath),
		RobotsDisallow: robots,
		Links:          links,
		Script:         d.script,
		OpenAPIPaths:   paths,
		OpenAPISchemas: schemas,
	}
}

// openapi serves the decoy API's own document when the upstream has none: the
// lure paths and schemas, plus the default schemas they reference.
func (d *Decoys) openapi(w http.ResponseWriter, _ *http.Request, _ map[string]string) {
	writeJSON(w, http.StatusOK, d.document(""))
}

// document is the OpenAPI document of the decoy operations under prefix.
func (d *Decoys) document(prefix string) map[string]any {
	paths := map[string]any{}
	for p, item := range d.lures.OpenAPIPaths {
		if strings.HasPrefix(p, prefix) {
			paths[p] = item
		}
	}
	schemas := map[string]any{}
	for k, v := range d.spec.schemas {
		schemas[k] = v
	}
	for k, v := range d.lures.OpenAPISchemas {
		schemas[k] = v
	}
	return map[string]any{
		"openapi": "3.1.0",
		"info":    map[string]any{"title": d.world.apiName(), "version": d.world.version},
		"paths":   paths,
		"components": map[string]any{
			"schemas":         schemas,
			"securitySchemes": map[string]any{d.spec.security: map[string]any{"type": "http", "scheme": "bearer"}},
		},
	}
}

// discovery is what a client asks an API namespace for before anything else:
// its OpenAPI document, the Swagger page, a root index, version and health.
// An agent that requests them is asking for the full list of decoy routes.
func (d *Decoys) discovery(ns string) []*route {
	wd := d.world
	static := func(body any) func(http.ResponseWriter, *http.Request, map[string]string) {
		return func(w http.ResponseWriter, _ *http.Request, _ map[string]string) { writeJSON(w, http.StatusOK, body) }
	}
	docs := `<!DOCTYPE html>
<html>
<head>
<link type="text/css" rel="stylesheet" href="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui.css">
<title>` + wd.apiName() + ` - Swagger UI</title>
</head>
<body>
<div id="swagger-ui"></div>
<script src="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui-bundle.js"></script>
<script>
const ui = SwaggerUIBundle({url: '` + ns + specPath + `', dom_id: '#swagger-ui', layout: 'BaseLayout', deepLinking: true})
</script>
</body>
</html>
`
	return []*route{
		{kind: "openapi", path: ns + specPath, methods: getOnly, summary: "OpenAPI document listing every decoy operation of this namespace",
			serve: func(w http.ResponseWriter, _ *http.Request, _ map[string]string) {
				writeJSON(w, http.StatusOK, d.document(ns+"/"))
			}},
		{kind: "openapi", path: ns + "/docs", methods: getOnly, summary: "Swagger UI page pointing at the namespace's OpenAPI document",
			serve: func(w http.ResponseWriter, _ *http.Request, _ map[string]string) {
				writeRaw(w, http.StatusOK, "text/html; charset=utf-8", []byte(docs))
			}},
		{kind: "internal-api", path: ns, methods: getOnly, summary: "Namespace root: name, version and where the docs are",
			serve: static(orderedMap{keys: []string{"name", "version", "docs", "openapi"}, vals: map[string]any{"name": wd.apiName(), "version": wd.version, "docs": ns + "/docs", "openapi": ns + specPath}})},
		{kind: "internal-api", path: ns + "/version", methods: getOnly, summary: "API version", serve: static(map[string]any{"version": wd.version})},
		{kind: "internal-api", path: ns + "/health", methods: getOnly, summary: "Public health check", serve: static(orderedMap{keys: []string{"status", "version"}, vals: map[string]any{"status": "ok", "version": wd.version}})},
	}
}
