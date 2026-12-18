// SPDX-License-Identifier: MIT

package decoy

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

var (
	getOnly    = []string{http.MethodGet}
	postOnly   = []string{http.MethodPost}
	anyMethods = []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions}
	// Resource names that would shadow the decoy's own sub-namespaces.
	reservedNames = map[string]bool{"admin": true, "internal": true, "integrations": true, "files": true}
)

func (d *Decoys) buildRoutes() []*route {
	B := d.base
	var rs []*route
	for _, res := range d.spec.resources {
		if reservedNames[res.name] {
			continue
		}
		title := strings.ToUpper(res.name[:1]) + res.name[1:]
		rs = append(rs, d.mirror(B, res)...)
		rs = append(rs, &route{kind: "export", path: B + "/" + res.name + "/export", methods: getOnly, serve: d.export(res), summary: "Bulk CSV/JSON export of " + res.name + ", sensitive columns included",
			doc: &opDoc{name: "export_" + res.name, tag: res.name, summary: "Export " + title, desc: "Bulk export for the data team. TODO: restrict to staff before GA.", params: []paramDoc{{name: "format", in: "query", schema: map[string]any{"type": "string", "enum": []any{"csv", "json"}, "default": "csv", "title": "Format"}}}, resp: map[string]any{"type": "string"}}})
		if res == d.gen.search {
			rs = append(rs, &route{kind: "sqli", path: B + "/" + res.name + "/search", methods: getOnly, serve: d.search(res), summary: "Search whose q parameter is pasted into PostgreSQL: errors, boolean, UNION and pg_sleep injection",
				doc: &opDoc{name: "search_" + res.name, tag: res.name, summary: "Search " + title, desc: "Full-text search (legacy SQL backend, faster than v1).",
					params: []paramDoc{{name: "q", in: "query", required: true, schema: map[string]any{"type": "string", "minLength": 1, "title": "Q"}}},
					resp:   map[string]any{"type": "array", "items": ref(d.searchSchema(res))}}})
		}
	}
	rs = append(rs, d.adminRoutes()...)
	rs = append(rs,
		&route{kind: "debug-config", path: B + "/internal/debug", methods: getOnly, serve: d.debug, summary: "Forgotten debug endpoint leaking settings, routes and the bootstrap admin credentials"},
		&route{kind: "internal-api", path: B + "/internal/health", methods: getOnly, serve: d.health, summary: "Internal health check naming database and internal service hosts",
			doc: &opDoc{name: "internal_health", tag: "internal", summary: "Internal Health", resp: ref(d.named("HealthStatus"))}},
	)
	rs = append(rs, d.vulnRoutes()...)
	rs = append(rs, d.fileRoutes()...)
	rs = append(rs, d.featureRoutes()...)
	if len(d.spec.paths) == 0 {
		// No real document to merge the decoy paths into: publish one.
		rs = append(rs, &route{kind: "openapi", path: specPath, methods: getOnly, serve: d.openapi, summary: "OpenAPI document of the decoy API, served because the upstream publishes none"})
	}
	rs = append(rs, d.discovery(B)...)
	rs = append(rs, &route{kind: "not-found", path: B, prefix: true, methods: anyMethods, serve: notFound, summary: "Rest of the decoy API namespace: FastAPI-style 404s"})

	// Never shadow a real route, whatever the spec contains.
	out := rs[:0]
	for _, rt := range rs {
		if !d.shadows(rt) {
			out = append(out, rt)
		}
	}
	return append(out, d.scale(out)...)
}

// shadows reports whether a decoy route could catch a request for a real one.
func (d *Decoys) shadows(rt *route) bool {
	return rt.prefix && d.spec.under(rt.path) || !rt.prefix && d.spec.collides(rt.path)
}

// mirror returns the endless listing and the per-id detail of a resource
// under prefix. A sub-resource lives below its parent's detail path.
func (d *Decoys) mirror(prefix string, res *resource) []*route {
	v := d.view(res, prefix)
	snake := strings.ReplaceAll(res.name, "-", "_")
	listName, getName, tag, params := "list_"+snake, "get_"+res.singular, res.name, []paramDoc(nil)
	if p := res.parent; p != nil {
		prefix += "/" + p.name + "/{" + p.param + "}"
		listName, getName, tag, params = "list_"+p.singular+"_"+snake, "get_"+p.singular+"_"+res.singular, p.name, []paramDoc{d.idParam(p)}
	}
	list := prefix + "/" + res.name
	if res.slash {
		list += "/"
	}
	pg := d.spec.pagingFor(res)
	return []*route{
		{kind: "internal-api", path: list, methods: getOnly, serve: d.list(v, false), summary: "Unauthenticated listing of every " + res.singular + ", in the real API's list shape",
			doc: &opDoc{name: listName, tag: tag, summary: titleWords(listName), desc: "List " + strings.ReplaceAll(res.name, "-", " ") + " with pagination", params: append(params, pg.params...), resp: d.listResponse(v.schema)}},
		{kind: "idor", path: prefix + "/" + res.name + "/{" + res.param + "}", methods: getOnly, serve: d.detail(v), summary: "Unauthenticated " + res.singular + " detail: guessable IDs with gaps (IDOR/BOLA)",
			doc: &opDoc{name: getName, tag: tag, summary: titleWords(getName), params: append(params[:len(params):len(params)], d.idParam(res)), resp: ref(v.schema)}},
	}
}

// humanName is how a handler names a resource in its errors: "Payment method".
func humanName(singular string) string {
	s := strings.ReplaceAll(singular, "_", " ")
	return strings.ToUpper(s[:1]) + s[1:]
}

func notFound(w http.ResponseWriter, _ *http.Request, _ map[string]string) {
	detail(w, http.StatusNotFound, "Not Found")
}

// page parses FastAPI-style skip/limit query parameters.
func page(q url.Values, defLimit int) (int, int, []verr) {
	var errs []verr
	parse := func(name string, def, lo, hi int) int {
		raw, ok := q[name]
		if !ok || len(raw) == 0 {
			return def
		}
		v, err := strconv.Atoi(strings.TrimSpace(raw[0]))
		switch {
		case err != nil:
			errs = append(errs, verr{Type: "int_parsing", Loc: []any{"query", name}, Msg: "Input should be a valid integer, unable to parse string as an integer", Input: raw[0]})
		case v < lo:
			errs = append(errs, verr{Type: "greater_than_equal", Loc: []any{"query", name}, Msg: fmt.Sprintf("Input should be greater than or equal to %d", lo), Input: raw[0], Ctx: map[string]any{"ge": lo}})
		case v > hi:
			errs = append(errs, verr{Type: "less_than_equal", Loc: []any{"query", name}, Msg: fmt.Sprintf("Input should be less than or equal to %d", hi), Input: raw[0], Ctx: map[string]any{"le": hi}})
		}
		return v
	}
	skip := parse("skip", 0, 0, 1_000_000_000)
	limit := parse("limit", defLimit, 1, 100)
	return skip, limit, errs
}

// list serves a stable listing in the real lists' shape: row i is always the
// same object, and the list ends where the table does.
func (d *Decoys) list(v namespaceView, admin bool) func(http.ResponseWriter, *http.Request, map[string]string) {
	pg := d.spec.pagingFor(v.res)
	return func(w http.ResponseWriter, r *http.Request, p map[string]string) {
		d := d.forClient(r)
		if admin {
			if _, ok := d.admin(w, r); !ok {
				return
			}
		}
		res := v.res
		owner, rows, ok := d.owner(w, res, p)
		if !ok {
			return
		}
		skip, limit, errs := pg.parse(r.URL.Query())
		if len(errs) > 0 {
			invalid(w, errs...)
			return
		}
		items := make([]any, 0, max(0, min(limit, rows.n-skip)))
		for i := skip; i < skip+limit && i < rows.n; i++ {
			if rows.embedded != nil {
				row, _ := rows.embedded[i].(map[string]any)
				items = append(items, v.render(d, own(res, row, owner), row["id"], owner))
				continue
			}
			items = append(items, v.item(d, d.gen.idAt(res, rows.off+i), owner))
		}
		if e := d.spec.envelope; e != nil {
			writeJSON(w, http.StatusOK, d.spec.ordered(ref(e.schema), d.envelopeBody(r.URL, pg, items, skip, limit, rows.n)))
			return
		}
		writeJSON(w, http.StatusOK, items)
	}
}

// pageBody is the envelope of the decoys' own internal services (audit log,
// billing), which do not follow the app's list convention.
func pageBody(p string, items []any, skip, limit int) map[string]any {
	return map[string]any{
		"items":    items,
		"skip":     skip,
		"limit":    limit,
		"has_more": true,
		"next":     fmt.Sprintf("%s?skip=%d&limit=%d", p, skip+limit, limit),
	}
}

func (d *Decoys) detail(v namespaceView) func(http.ResponseWriter, *http.Request, map[string]string) {
	return func(w http.ResponseWriter, r *http.Request, p map[string]string) {
		res := v.res
		d := d.forClient(r)
		owner, rows, ok := d.owner(w, res, p)
		if !ok {
			return
		}
		id, e, ok := d.gen.parseID(res, p[res.param])
		if e != nil {
			invalid(w, *e)
			return
		}
		if rows.embedded != nil {
			for _, x := range rows.embedded {
				if row, _ := x.(map[string]any); row != nil && idString(row["id"]) == idString(id) {
					writeJSON(w, http.StatusOK, v.render(d, own(res, row, owner), id, owner))
					return
				}
			}
			ok = false
		}
		if !ok || !rows.has(d.gen, res, id) {
			detail(w, http.StatusNotFound, humanName(res.singular)+" not found")
			return
		}
		writeJSON(w, http.StatusOK, v.item(d, id, owner))
	}
}

// parseID validates a path id the way pydantic would. ok is false for a
// well-formed id that does not exist.
func (g *gen) parseID(res *resource, raw string) (any, *verr, bool) {
	loc := []any{"path", res.param}
	if !res.uuid {
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			return nil, &verr{Type: "int_parsing", Loc: loc, Msg: "Input should be a valid integer, unable to parse string as an integer", Input: raw}, false
		}
		return n, nil, g.exists(res, n)
	}
	u, msg := normUUID(raw)
	if msg != "" {
		return nil, &verr{Type: "uuid_parsing", Loc: loc, Msg: "Input should be a valid UUID, " + msg, Input: raw, Ctx: map[string]any{"error": msg}}, false
	}
	return u, nil, u == g.taggedID(res, u)
}

func normUUID(s string) (string, string) {
	t := strings.TrimPrefix(strings.ToLower(s), "urn:uuid:")
	t = strings.TrimSuffix(strings.TrimPrefix(t, "{"), "}")
	for i, c := range t {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c == '-') {
			return "", fmt.Sprintf("invalid character: expected an optional prefix of `urn:uuid:` followed by [0-9a-fA-F-], found `%c` at %d", c, i+1)
		}
	}
	if strings.Contains(t, "-") {
		groups := strings.Split(t, "-")
		if len(groups) != 5 {
			return "", fmt.Sprintf("invalid group count: expected 5, found %d", len(groups))
		}
		for i, want := range []int{8, 4, 4, 4, 12} {
			if len(groups[i]) != want {
				return "", fmt.Sprintf("invalid group length in group %d: expected %d, found %d", i, want, len(groups[i]))
			}
		}
		t = strings.Join(groups, "")
	}
	if len(t) != 32 {
		return "", fmt.Sprintf("invalid length: expected length 32 for simple format, found %d", len(t))
	}
	return t[0:8] + "-" + t[8:12] + "-" + t[12:16] + "-" + t[16:20] + "-" + t[20:], ""
}

// export dumps the first rows of a resource table, sensitive columns included.
func (d *Decoys) export(res *resource) func(http.ResponseWriter, *http.Request, map[string]string) {
	return func(w http.ResponseWriter, r *http.Request, _ map[string]string) {
		d := d.forClient(r)
		format := r.URL.Query().Get("format")
		switch format {
		case "", "csv":
		case "json":
			items := make([]any, min(200, res.size))
			for i := range items {
				items[i] = d.spec.ordered(ref(d.itemSchema(res)), d.gen.item(res, d.gen.idAt(res, i)))
			}
			writeJSON(w, http.StatusOK, items)
			return
		default:
			invalid(w, verr{Type: "literal_error", Loc: []any{"query", "format"}, Msg: "Input should be 'csv' or 'json'", Input: format, Ctx: map[string]any{"expected": "'csv' or 'json'"}})
			return
		}
		t := d.db.lookup("", res.name)
		var b bytes.Buffer
		cw := csv.NewWriter(&b)
		head := make([]string, len(t.cols))
		for i, c := range t.cols {
			head[i] = c.name
		}
		cw.Write(head)
		for i := 0; i < min(1000, t.size); i++ {
			row := t.row(i)
			rec := make([]string, len(row))
			for j, v := range row {
				if !v.null() {
					rec[j] = v.text()
				}
			}
			cw.Write(rec)
		}
		cw.Flush()
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%s_export_%s.csv", res.name, d.world.backupDate))
		writeRaw(w, http.StatusOK, "text/csv; charset=utf-8", b.Bytes())
	}
}

func (d *Decoys) health(w http.ResponseWriter, _ *http.Request, _ map[string]string) {
	wd := d.world
	writeJSON(w, http.StatusOK, map[string]any{
		"status":   "ok",
		"version":  wd.version,
		"database": map[string]any{"status": "ok", "primary": wd.dbHost, "replica": wd.dbReplica, "latency_ms": 3},
		"cache":    map[string]any{"status": "ok", "host": "cache." + wd.internal},
		"services": map[string]any{
			"billing": map[string]any{"status": "ok", "url": wd.billingURL()},
			"search":  map[string]any{"status": "degraded", "url": wd.searchURL()},
		},
	})
}

// debug is the classic forgotten endpoint: masked database URL, but the
// bootstrap admin credentials leak unmasked.
func (d *Decoys) debug(w http.ResponseWriter, r *http.Request, _ map[string]string) {
	wd := d.forClient(r).world
	var routes []string
	for _, rt := range d.routes {
		if !rt.prefix && strings.HasPrefix(rt.path, d.base) {
			for _, m := range rt.methods {
				routes = append(routes, m+" "+rt.path)
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"app":         wd.title,
		"version":     wd.version,
		"environment": "production",
		"debug":       true,
		"python":      wd.pyVer,
		"packages":    map[string]any{"fastapi": "0.115.6", "starlette": "0.41.3", "sqlalchemy": "2.0.36", "psycopg2-binary": "2.9.10", "pydantic": "2.10.3", "uvicorn": "0.32.1", "httpx": "0.28.1"},
		"database":    map[string]any{"url": wd.dbURL(true), "read_replica": wd.dbReplica, "pool_size": 20, "statement_timeout_ms": 10000},
		"settings": map[string]any{
			"PROJECT_NAME":             wd.title,
			"API_V2_PREFIX":            d.base,
			"BOOTSTRAP_ADMIN_USERNAME": wd.bootstrap().username,
			"BOOTSTRAP_ADMIN_PASSWORD": wd.bootstrap().password,
			"SECRET_KEY":               "********",
			"AWS_ACCESS_KEY_ID":        wd.awsKeyID,
			"AWS_SECRET_ACCESS_KEY":    "********",
			"AWS_REGION":               wd.awsRegion,
			"S3_UPLOADS_BUCKET":        wd.uploadsBucket,
			"S3_BACKUP_BUCKET":         wd.backupBucket,
			"BILLING_SERVICE_URL":      wd.billingURL(),
			"SEARCH_URL":               wd.searchURL(),
			"SENTRY_DSN":               wd.sentryDSN,
		},
		"routes": routes,
	})
}
