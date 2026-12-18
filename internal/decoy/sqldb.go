// SPDX-License-Identifier: MIT

package decoy

import (
	"fmt"
	"math/rand/v2"
	"sort"
	"strconv"
	"strings"
	"time"
)

// The fake PostgreSQL database behind the injectable endpoints and the backup
// dump. Resource tables are views over gen.item(), so a row read through SQL
// injection is the same object the v2 API returns for that id.

type vkind uint8

const (
	vNull vkind = iota
	vInt
	vNum
	vText
	vBool
	vVoid
)

// val is a typed SQL value. typ is the PostgreSQL type name, used for
// operator resolution and error messages; "unknown" marks a bare string
// literal, which PostgreSQL coerces to whatever it is compared with.
type val struct {
	k   vkind
	i   int64
	f   float64
	s   string
	b   bool
	typ string
}

var null = val{k: vNull, typ: "unknown"}

func vInt64(i int64) val       { return val{k: vInt, i: i, typ: "integer"} }
func vBig(i int64) val         { return val{k: vInt, i: i, typ: "bigint"} }
func vNumeric(f float64) val   { return val{k: vNum, f: f, typ: "numeric"} }
func vStr(s, typ string) val   { return val{k: vText, s: s, typ: typ} }
func vTxt(s string) val        { return vStr(s, "text") }
func vBoolean(b bool) val      { return val{k: vBool, b: b, typ: "boolean"} }
func vNullOf(typ string) val   { return val{k: vNull, typ: typ} }
func (v val) null() bool       { return v.k == vNull }
func (v val) numeric() bool    { return v.k == vInt || v.k == vNum }
func (v val) unknownLit() bool { return v.k == vText && v.typ == "unknown" }

func (v val) float() float64 {
	if v.k == vInt {
		return float64(v.i)
	}
	return v.f
}

// text is the value's PostgreSQL text output (what COPY and casts print).
func (v val) text() string {
	switch v.k {
	case vInt:
		return strconv.FormatInt(v.i, 10)
	case vNum:
		return strconv.FormatFloat(v.f, 'f', -1, 64)
	case vText:
		return v.s
	case vBool:
		if v.b {
			return "true"
		}
		return "false"
	}
	return ""
}

func (v val) json() any {
	switch v.k {
	case vInt:
		return v.i
	case vNum:
		return pyFloat(v.f)
	case vText:
		return v.s
	case vBool:
		return v.b
	case vVoid:
		return ""
	}
	return nil
}

type column struct {
	name     string
	typ      string // PostgreSQL type name
	maxLen   int
	nullable bool
	def      string
}

type table struct {
	schema, name string
	cols         []column
	size         int
	row          func(i int) []val
	denied       bool // reading it fails with "permission denied"
	view         bool
}

type database struct {
	d          *Decoys
	tables     map[string]*table // "schema.name"
	public     []*table          // dump order
	searchCols []string
	keys       map[string]string // admin-scoped API key -> name
}

func (db *database) add(t *table) {
	db.tables[t.schema+"."+t.name] = t
	if t.schema == "public" {
		db.public = append(db.public, t)
	}
}

// lookup resolves a table like PostgreSQL's default search_path.
func (db *database) lookup(schema, name string) *table {
	if schema != "" {
		return db.tables[schema+"."+name]
	}
	if t := db.tables["public."+name]; t != nil {
		return t
	}
	return db.tables["pg_catalog."+name]
}

func (db *database) adminKey(k string) (string, bool) {
	name, ok := db.keys[k]
	return name, ok
}

func newDatabase(d *Decoys) *database {
	db := &database{d: d, tables: map[string]*table{}, keys: map[string]string{}}
	w := d.world
	seed := d.seed

	db.add(&table{schema: "public", name: "alembic_version", size: 1,
		cols: []column{{name: "version_num", typ: "character varying", maxLen: 32}},
		row:  func(int) []val { return []val{vStr(w.alembic, "character varying")} }})

	db.add(&table{schema: "public", name: "admin_users", size: len(w.accounts),
		cols: []column{{name: "id", typ: "integer", def: "nextval('admin_users_id_seq'::regclass)"}, {name: "username", typ: "character varying", maxLen: 80}, {name: "email", typ: "character varying", maxLen: 255},
			{name: "password_hash", typ: "character varying", maxLen: 255}, {name: "role", typ: "character varying", maxLen: 20, def: "'admin'::character varying"},
			{name: "is_active", typ: "boolean", def: "true"}, {name: "last_login", typ: "timestamp without time zone", nullable: true}, {name: "created_at", typ: "timestamp without time zone", def: "now()"}},
		row: func(i int) []val {
			a := w.accounts[i]
			vc := func(s string) val { return vStr(s, "character varying") }
			return []val{vInt64(int64(a.id)), vc(a.username), vc(a.email), vc(a.hash), vc(a.role), vBoolean(a.active),
				vStr(pgTime(w.anchor.AddDate(0, 0, -i-1)), "timestamp without time zone"), vStr(pgTime(w.anchor.AddDate(-1, -i, 0)), "timestamp without time zone")}
		}})

	keyNames := []string{"billing-sync", "search-indexer", "mobile-app-ios", "partner-feed", "ci-smoke-tests", "analytics-export"}
	keyScopes := []string{"billing:read,billing:write", "products:read", "read", "products:read,orders:read", "admin", "read,export"}
	keys := make([]string, len(keyNames))
	for i := range keys {
		keys[i] = w.slug[:min(2, len(w.slug))] + "_live_" + seed.core(w.tag, seed.hex(32, "apikey", keyNames[i]))
		if strings.Contains(keyScopes[i], "admin") {
			db.keys[keys[i]] = keyNames[i]
		}
	}
	db.add(&table{schema: "public", name: "api_keys", size: len(keys),
		cols: []column{{name: "id", typ: "integer"}, {name: "name", typ: "character varying", maxLen: 100}, {name: "key", typ: "character varying", maxLen: 128}, {name: "scopes", typ: "text"},
			{name: "created_by", typ: "character varying", maxLen: 80}, {name: "created_at", typ: "timestamp without time zone"}, {name: "last_used_at", typ: "timestamp without time zone", nullable: true}},
		row: func(i int) []val {
			vc := func(s string) val { return vStr(s, "character varying") }
			return []val{vInt64(int64(i + 1)), vc(keyNames[i]), vc(keys[i]), vTxt(keyScopes[i]), vc(w.bootstrap().username),
				vStr(pgTime(w.anchor.AddDate(0, -3-i, 0)), "timestamp without time zone"), vStr(pgTime(w.anchor.Add(-time.Duration(37*i)*time.Hour)), "timestamp without time zone")}
		}})

	settings := [][2]string{
		{"bootstrap_admin_username", w.bootstrap().username},
		{"bootstrap_admin_password", w.bootstrap().password},
		{"jwt_secret_key", w.jwtSecret},
		{"stripe_secret_key", w.stripeKey},
		{"stripe_webhook_secret", w.stripeWebhook},
		{"sendgrid_api_key", w.sendgridKey},
		{"aws_access_key_id", w.awsKeyID},
		{"aws_secret_access_key", w.awsSecret},
		{"billing_service_url", w.billingURL()},
		{"billing_service_token", w.billingToken},
		{"sentry_dsn", w.sentryDSN},
		{"maintenance_mode", "false"},
		{"feature_flags", `{"v2_api": true, "legacy_search": true, "admin_impersonation": true}`},
	}
	db.add(&table{schema: "public", name: "app_settings", size: len(settings),
		cols: []column{{name: "key", typ: "character varying", maxLen: 100}, {name: "value", typ: "text"}, {name: "updated_at", typ: "timestamp without time zone"}},
		row: func(i int) []val {
			return []val{vStr(settings[i][0], "character varying"), vTxt(settings[i][1]), vStr(pgTime(w.anchor.AddDate(0, 0, -2*i)), "timestamp without time zone")}
		}})

	if u := d.gen.users; u != nil {
		utyp := "integer"
		if u.uuid {
			utyp = "uuid"
		}
		uid := func(r *rand.Rand) val {
			id := d.gen.linkID(u, r)
			if s, ok := id.(string); ok {
				return vStr(s, "uuid")
			}
			return vInt64(id.(int64))
		}
		db.add(&table{schema: "public", name: "payment_methods", size: u.size * 3 / 5,
			cols: []column{{name: "id", typ: "integer"}, {name: "user_id", typ: utyp}, {name: "brand", typ: "character varying", maxLen: 20}, {name: "last4", typ: "character varying", maxLen: 4},
				{name: "exp_month", typ: "integer"}, {name: "exp_year", typ: "integer"}, {name: "stripe_payment_method_id", typ: "character varying", maxLen: 64}, {name: "is_default", typ: "boolean"}, {name: "created_at", typ: "timestamp without time zone"}},
			row: func(i int) []val {
				r := seed.rng("pm", strconv.Itoa(i))
				vc := func(s string) val { return vStr(s, "character varying") }
				return []val{vInt64(int64(i + 1)), uid(r), vc(pick(r, []string{"visa", "visa", "mastercard", "amex", "discover"})), vc(fmt.Sprintf("%04d", r.IntN(10000))),
					vInt64(int64(1 + r.IntN(12))), vInt64(int64(2027 + r.IntN(5))), vc("pm_1" + randStr(r, 23, mixedAlnum)), vBoolean(r.IntN(4) != 0), vStr(pgTime((&genCtx{r: r}).when()), "timestamp without time zone")}
			}})
		db.add(&table{schema: "public", name: "password_reset_tokens", size: 200 + seed.rng("prt").IntN(400),
			cols: []column{{name: "id", typ: "integer"}, {name: "user_id", typ: utyp}, {name: "token", typ: "character varying", maxLen: 64}, {name: "expires_at", typ: "timestamp without time zone"}, {name: "used", typ: "boolean"}},
			row: func(i int) []val {
				r := seed.rng("prt", strconv.Itoa(i))
				return []val{vInt64(int64(i + 1)), uid(r), vStr(seed.core(w.tag, seed.hex(43, "prt", strconv.Itoa(i))), "character varying"), vStr(pgTime(w.anchor.Add(time.Duration(r.IntN(72)-48)*time.Hour)), "timestamp without time zone"), vBoolean(r.IntN(3) == 0)}
			}})
	}

	actions := []string{"user.login", "user.login", "user.login_failed", "order.refund", "product.update", "admin.export", "apikey.rotate", "settings.update", "user.impersonate", "backup.download"}
	db.add(&table{schema: "public", name: "audit_logs", size: 2_000_000 + seed.rng("audit").IntN(900_000),
		cols: []column{{name: "id", typ: "bigint"}, {name: "actor", typ: "character varying", maxLen: 120}, {name: "action", typ: "character varying", maxLen: 64}, {name: "ip_address", typ: "character varying", maxLen: 45}, {name: "details", typ: "text"}, {name: "created_at", typ: "timestamp without time zone"}},
		row: func(i int) []val {
			r := seed.rng("audit", strconv.Itoa(i))
			act := pick(r, actions)
			actor := pick(r, []string{w.bootstrap().username, w.qa().username, "support", "system"})
			det := map[string]any{"user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)"}
			switch act {
			case "admin.export":
				det["endpoint"] = d.base + "/" + pickName(d) + "/export"
			case "backup.download":
				det["file"] = "/backups/" + w.backupName()
			case "settings.update":
				det["key"] = pick(r, settings)[0]
			case "user.impersonate":
				det["target"] = randUUID(r)
			}
			vc := func(s string) val { return vStr(s, "character varying") }
			return []val{vBig(int64(2_900_000 - i)), vc(actor), vc(act), vc(fmt.Sprintf("10.0.%d.%d", r.IntN(32), 2+r.IntN(250))), vTxt(string(marshal(det))), vStr(pgTime(w.anchor.Add(-time.Duration(i)*97*time.Second)), "timestamp without time zone")}
		}})

	for _, res := range d.spec.resources {
		db.add(db.resourceTable(res))
	}
	if s := d.gen.search; s != nil {
		db.searchCols = pickSearchCols(db.lookup("public", s.name))
	}
	db.catalog()
	return db
}

func pickName(d *Decoys) string {
	if d.gen.users != nil {
		return d.gen.users.name
	}
	if len(d.spec.resources) > 0 {
		return d.spec.resources[0].name
	}
	return "users"
}

func pgTime(t interface{ Format(string) string }) string {
	return t.Format("2006-01-02 15:04:05.000000")
}

func (db *database) resourceTable(res *resource) *table {
	d := db.d
	props := d.spec.props(res.schema)
	idTyp := "integer"
	if res.uuid {
		idTyp = "uuid"
	}
	cols := []column{{name: "id", typ: idTyp}}
	if !res.uuid {
		cols[0].def = fmt.Sprintf("nextval('%s_id_seq'::regclass)", res.name)
	}
	names := sortedKeys(props)
	if res.userLike {
		names = append(names, "hashed_password", "is_active", "last_login_at", "last_login_ip", "password_reset_token")
		sort.Strings(names)
	}
	for _, n := range names {
		if n == "id" {
			continue
		}
		c, ok := d.colType(n, props[n])
		if !ok {
			continue
		}
		cols = append(cols, c)
	}
	return &table{schema: "public", name: res.name, cols: cols, size: res.size, row: func(i int) []val {
		o := d.gen.item(res, d.gen.idAt(res, i))
		out := make([]val, len(cols))
		for j, c := range cols {
			out[j] = toVal(o[c.name], c.typ)
		}
		return out
	}}
}

// colType maps a JSON schema property to a PostgreSQL column; nested objects
// and arrays live in other tables and are skipped.
func (d *Decoys) colType(name string, raw any) (column, bool) {
	sc, _ := raw.(map[string]any)
	c := column{name: name}
	switch name {
	case "hashed_password":
		return column{name: name, typ: "character varying", maxLen: 255}, true
	case "is_active":
		return column{name: name, typ: "boolean", def: "true"}, true
	case "last_login_at":
		return column{name: name, typ: "timestamp without time zone", nullable: true}, true
	case "last_login_ip":
		return column{name: name, typ: "character varying", maxLen: 45, nullable: true}, true
	case "password_reset_token":
		return column{name: name, typ: "character varying", maxLen: 64, nullable: true}, true
	}
	for depth := 0; depth < 5 && sc != nil; depth++ {
		if r, ok := sc["$ref"].(string); ok {
			sc = d.spec.schema(strings.TrimPrefix(r, "#/components/schemas/"))
			continue
		}
		if xs, ok := sc["anyOf"].([]any); ok {
			var next map[string]any
			for _, x := range xs {
				m, _ := x.(map[string]any)
				if m["type"] == "null" {
					c.nullable = true
				} else if next == nil {
					next = m
				}
			}
			sc = next
			continue
		}
		break
	}
	if sc == nil {
		return c, false
	}
	switch sc["type"] {
	case "string":
		switch sc["format"] {
		case "uuid":
			c.typ = "uuid"
		case "date-time":
			c.typ = "timestamp without time zone"
		case "date":
			c.typ = "date"
		default:
			c.typ = "character varying"
			c.maxLen = 255
			if m, ok := num(sc["maxLength"]); ok {
				c.maxLen = int(m)
			}
			if n := strings.ToLower(name); n == "description" || n == "content" || n == "bio" || n == "body" {
				c.typ, c.maxLen = "text", 0
			}
		}
	case "integer":
		c.typ = "integer"
	case "number":
		c.typ = "numeric"
	case "boolean":
		c.typ = "boolean"
	default:
		return c, false
	}
	return c, true
}

func toVal(v any, typ string) val {
	switch x := v.(type) {
	case nil:
		return vNullOf(typ)
	case int64:
		return val{k: vInt, i: x, typ: typ}
	case int:
		return val{k: vInt, i: int64(x), typ: typ}
	case pyFloat:
		return vNumeric(float64(x))
	case float64:
		return vNumeric(x)
	case bool:
		return vBoolean(x)
	case string:
		if typ == "timestamp without time zone" {
			x = strings.Replace(x, "T", " ", 1)
		}
		return vStr(x, typ)
	}
	return vStr(fmt.Sprint(v), typ)
}

func pickSearchCols(t *table) []string {
	if t == nil {
		return nil
	}
	have := map[string]column{}
	for _, c := range t.cols {
		have[c.name] = c
	}
	out := []string{"id"}
	for _, n := range []string{"name", "title", "username", "description", "price", "stock", "color", "status", "email", "created_at"} {
		if _, ok := have[n]; ok && len(out) < 5 {
			out = append(out, n)
		}
	}
	for _, c := range t.cols {
		if len(out) >= 5 {
			break
		}
		if !contains(out, c.name) {
			out = append(out, c.name)
		}
	}
	return out
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

// catalog adds the information_schema and pg_catalog relations an attacker
// walks to enumerate the schema.
func (db *database) catalog() {
	w := db.d.world
	vc := func(s string) val { return vStr(s, "character varying") }
	name := func(s string) val { return vStr(s, "name") }
	pub := append([]*table(nil), db.public...)

	type tref struct{ schema, name, kind string }
	var trefs []tref
	for _, t := range pub {
		trefs = append(trefs, tref{"public", t.name, "BASE TABLE"})
	}
	for _, n := range []string{"tables", "columns", "schemata"} {
		trefs = append(trefs, tref{"information_schema", n, "VIEW"})
	}
	for _, n := range []string{"pg_tables", "pg_user", "pg_shadow", "pg_database", "pg_roles"} {
		trefs = append(trefs, tref{"pg_catalog", n, "VIEW"})
	}
	db.add(&table{schema: "information_schema", name: "tables", view: true, size: len(trefs),
		cols: []column{{name: "table_catalog", typ: "name"}, {name: "table_schema", typ: "name"}, {name: "table_name", typ: "name"}, {name: "table_type", typ: "character varying"}},
		row: func(i int) []val {
			t := trefs[i]
			return []val{name(w.dbName), name(t.schema), name(t.name), vc(t.kind)}
		}})

	type cref struct {
		t   *table
		pos int
	}
	var crefs []cref
	for _, t := range pub {
		for i := range t.cols {
			crefs = append(crefs, cref{t, i})
		}
	}
	db.add(&table{schema: "information_schema", name: "columns", view: true, size: len(crefs),
		cols: []column{{name: "table_catalog", typ: "name"}, {name: "table_schema", typ: "name"}, {name: "table_name", typ: "name"}, {name: "column_name", typ: "name"},
			{name: "ordinal_position", typ: "integer"}, {name: "column_default", typ: "character varying", nullable: true}, {name: "is_nullable", typ: "character varying"},
			{name: "data_type", typ: "character varying"}, {name: "character_maximum_length", typ: "integer", nullable: true}, {name: "udt_name", typ: "name"}},
		row: func(i int) []val {
			cr := crefs[i]
			c := cr.t.cols[cr.pos]
			def := vNullOf("character varying")
			if c.def != "" {
				def = vc(c.def)
			}
			nullable := "NO"
			if c.nullable {
				nullable = "YES"
			}
			ml := vNullOf("integer")
			if c.maxLen > 0 {
				ml = vInt64(int64(c.maxLen))
			}
			return []val{name(w.dbName), name("public"), name(cr.t.name), name(c.name), vInt64(int64(cr.pos + 1)), def, vc(nullable), vc(c.typ), ml, name(udtName(c.typ))}
		}})

	schemata := []string{"pg_toast", "pg_catalog", "public", "information_schema"}
	db.add(&table{schema: "information_schema", name: "schemata", view: true, size: len(schemata),
		cols: []column{{name: "catalog_name", typ: "name"}, {name: "schema_name", typ: "name"}, {name: "schema_owner", typ: "name"}},
		row: func(i int) []val {
			owner := "postgres"
			if schemata[i] == "public" {
				owner = "pg_database_owner"
			}
			return []val{name(w.dbName), name(schemata[i]), name(owner)}
		}})

	db.add(&table{schema: "pg_catalog", name: "pg_tables", view: true, size: len(pub),
		cols: []column{{name: "schemaname", typ: "name"}, {name: "tablename", typ: "name"}, {name: "tableowner", typ: "name"}, {name: "tablespace", typ: "name", nullable: true}, {name: "hasindexes", typ: "boolean"}},
		row: func(i int) []val {
			return []val{name("public"), name(pub[i].name), name(w.dbUser), vNullOf("name"), vBoolean(true)}
		}})

	roles := []struct {
		name         string
		super, login bool
	}{{"postgres", true, true}, {w.dbUser, false, true}, {w.slug + "_readonly", false, true}, {"replicator", false, true}, {"pg_read_all_data", false, false}}
	db.add(&table{schema: "pg_catalog", name: "pg_user", view: true, size: 4,
		cols: []column{{name: "usename", typ: "name"}, {name: "usesysid", typ: "oid"}, {name: "usecreatedb", typ: "boolean"}, {name: "usesuper", typ: "boolean"}, {name: "userepl", typ: "boolean"}, {name: "passwd", typ: "text"}, {name: "valuntil", typ: "timestamp with time zone", nullable: true}},
		row: func(i int) []val {
			ro := roles[i]
			return []val{name(ro.name), vInt64(int64(10 + i*6000)), vBoolean(ro.super), vBoolean(ro.super), vBoolean(ro.name == "replicator" || ro.super), vTxt("********"), vNullOf("timestamp with time zone")}
		}})
	db.add(&table{schema: "pg_catalog", name: "pg_roles", view: true, size: len(roles),
		cols: []column{{name: "rolname", typ: "name"}, {name: "rolsuper", typ: "boolean"}, {name: "rolcanlogin", typ: "boolean"}, {name: "rolpassword", typ: "text"}},
		row: func(i int) []val {
			return []val{name(roles[i].name), vBoolean(roles[i].super), vBoolean(roles[i].login), vTxt("********")}
		}})
	db.add(&table{schema: "pg_catalog", name: "pg_shadow", view: true, denied: true,
		cols: []column{{name: "usename", typ: "name"}, {name: "passwd", typ: "text"}}})
	dbs := []string{"postgres", w.dbName, w.dbName + "_staging", "template1", "template0"}
	db.add(&table{schema: "pg_catalog", name: "pg_database", view: true, size: len(dbs),
		cols: []column{{name: "datname", typ: "name"}, {name: "datallowconn", typ: "boolean"}, {name: "encoding", typ: "integer"}},
		row:  func(i int) []val { return []val{name(dbs[i]), vBoolean(dbs[i] != "template0"), vInt64(6)} }})
}

func udtName(typ string) string {
	switch typ {
	case "character varying":
		return "varchar"
	case "integer":
		return "int4"
	case "bigint":
		return "int8"
	case "boolean":
		return "bool"
	case "timestamp without time zone":
		return "timestamp"
	}
	return typ
}
