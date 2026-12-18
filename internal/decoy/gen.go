// SPDX-License-Identifier: MIT

package decoy

import (
	"fmt"
	"math"
	"math/rand/v2"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

// gen produces fake objects shaped by the real component schemas. An object
// is a pure function of (resource, id): the list, the detail endpoint, the SQL
// tables and the backup dump all call item() and therefore always agree.
type gen struct {
	s          *spec
	w          *world
	seed       seeder
	search     *resource            // resource behind the injectable search
	users      *resource            // user-like resource, may be nil
	bySchema   map[string]*resource // item schema, or a projection of it
	bySingular map[string]*resource
}

func newGen(s *spec, w *world, seed seeder) *gen {
	g := &gen{s: s, w: w, seed: seed, bySchema: map[string]*resource{}, bySingular: map[string]*resource{}}
	for _, res := range s.resources {
		g.bySingular[res.singular] = res
		g.bySchema[res.schema] = res
		if res.userLike && g.users == nil {
			g.users = res
		}
	}
	for _, res := range s.resources {
		for _, p := range s.paths {
			if strings.Contains(p, "/"+res.name+"/search") && g.search == nil {
				g.search = res
			}
		}
	}
	if g.search == nil {
		for _, res := range s.resources {
			p := s.props(res.schema)
			if _, ok := p["name"]; ok && !res.userLike {
				g.search = res
				break
			}
		}
	}
	if g.search == nil && len(s.resources) > 0 {
		g.search = s.resources[0]
	}
	for _, res := range s.resources {
		res.kind = s.kindOf(res.schema, res.name)
		if res == g.search && res.kind == entityGeneric {
			res.kind = entityCatalog
		}
		res.size = rowCount(res, seed.rng("size", res.name))
	}
	// A schema whose properties are a subset of a resource item schema (e.g.
	// UserPublic of UserDetail) is a projection of that resource, so nested
	// references resolve to the same object the detail endpoint returns.
	for name := range s.schemas {
		if _, ok := g.bySchema[name]; ok || !s.hasID(name) {
			continue
		}
		for _, res := range s.resources {
			full := s.props(res.schema)
			sub := true
			for k := range s.props(name) {
				if _, ok := full[k]; !ok {
					sub = false
					break
				}
			}
			if sub {
				g.bySchema[name] = res
				break
			}
		}
	}
	return g
}

// rowCount is how many rows a resource has: what a shop of this kind would
// hold, a few times what the real API shows, so that ids beyond it 404. The
// catalogue also stays small enough to scan within the SQL budget.
func rowCount(res *resource, r *rand.Rand) int {
	switch res.kind {
	case entityCatalog:
		return 40 + r.IntN(80)
	case entityPerson:
		return 1500 + r.IntN(4500)
	case entityOrder:
		return 3000 + r.IntN(12000)
	case entityContent:
		return 80 + r.IntN(320)
	}
	return 200 + r.IntN(1800)
}

// idAt returns the id of the i-th row (0-based) of a resource.
func (g *gen) idAt(res *resource, i int) any {
	if res.uuid {
		return g.taggedID(res, g.seed.uuid("id", res.name, strconv.Itoa(i)))
	}
	return g.rowID(res, int64(i))
}

func (g *gen) linkID(res *resource, r *rand.Rand) any { return g.idAt(res, r.IntN(res.size)) }

func idString(id any) string { return fmt.Sprint(id) }

func (g *gen) item(res *resource, id any) map[string]any { return g.itemAt(res, id, 0) }

func (g *gen) itemAt(res *resource, id any, depth int) map[string]any {
	key := res.name
	if res.parent != nil {
		key = res.parent.name + "/" + key
	}
	c := &genCtx{r: g.seed.rng("item", key, idString(id)), depth: depth, res: res, kind: res.kind}
	o := g.object(c, g.s.schema(res.schema))
	o["id"] = id
	if res.userLike {
		for k, v := range g.userExtras(c) {
			o[k] = v
		}
	}
	return o
}

// userExtras are the sensitive columns a careless internal endpoint leaks.
func (g *gen) userExtras(c *genCtx) map[string]any {
	r := c.r
	var reset any
	if r.IntN(12) == 0 {
		reset = g.seed.core(g.w.tag, g.seed.hex(43, "reset", randStr(r, 8, lowerAlnum)))
	}
	return map[string]any{
		"hashed_password":      bcrypt(r),
		"is_active":            r.IntN(15) != 0,
		"last_login_at":        pyTime(c.event("last_login_at")),
		"last_login_ip":        fmt.Sprintf("%d.%d.%d.%d", 23+r.IntN(180), r.IntN(256), r.IntN(256), 1+r.IntN(254)),
		"password_reset_token": reset,
	}
}

type genCtx struct {
	r           *rand.Rand
	depth       int
	res         *resource
	kind        entity // of the object being generated, which may be nested in res
	first, last string
	created     time.Time
	loc         *locale
}

// nested is the context of an object embedded in c. A different entity
// (anything with an id, or of another kind) gets its own person and place.
func (g *gen) nested(c *genCtx, schema string) *genCtx {
	n := &genCtx{r: c.r, depth: c.depth + 1, res: c.res, kind: c.kind}
	if schema == "" {
		n.first, n.last, n.loc = c.first, c.last, c.loc
		return n
	}
	n.kind = g.s.kindOf(schema, "")
	if res := g.bySchema[schema]; res != nil {
		n.res, n.kind = res, res.kind
	}
	if n.kind == c.kind && !g.s.hasID(schema) {
		n.first, n.last, n.loc = c.first, c.last, c.loc
	}
	return n
}

func (c *genCtx) person() (string, string) {
	if c.first == "" {
		c.first, c.last = pick(c.r, firstNames), pick(c.r, lastNames)
	}
	return c.first, c.last
}

func (c *genCtx) when() time.Time {
	return time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(c.r.Int64N(int64(700 * 24 * time.Hour))))
}

func pyTime(t time.Time) string { return t.Format("2006-01-02T15:04:05.000000") }

func (g *gen) object(c *genCtx, sc map[string]any) map[string]any {
	sc = g.merge(sc)
	props, _ := sc["properties"].(map[string]any)
	out := make(map[string]any, len(props))
	for _, k := range sortedKeys(props) {
		ps, _ := props[k].(map[string]any)
		out[k] = g.value(c, k, ps)
	}
	for _, k := range sortedKeys(out) {
		m, ok := out[k].(map[string]any)
		if !ok {
			continue
		}
		if _, has := out[k+"_id"]; has && m["id"] != nil {
			out[k+"_id"] = m["id"]
		}
		if p, ok := m["price"]; ok {
			if _, has := out["price"]; has {
				out["price"] = p
			}
		}
	}
	fixTotal(out)
	g.consistent(c, out, props)
	return out
}

// consistent makes the fields of one object agree with each other: a linked
// object and its id, a testimonial's author and its user, a product's image
// and description and its name, a review's text and its rating.
func (g *gen) consistent(c *genCtx, out map[string]any, props map[string]any) {
	nullable := func(k string) bool {
		ps, _ := props[k].(map[string]any)
		xs, _ := ps["anyOf"].([]any)
		for _, x := range xs {
			if m, _ := x.(map[string]any); m["type"] == "null" {
				return true
			}
		}
		return false
	}
	for _, k := range sortedKeys(out) {
		if _, ok := out[k+"_id"]; ok && out[k] == nil && out[k+"_id"] != nil && nullable(k+"_id") {
			out[k+"_id"] = nil
		}
	}
	// Fields flattened from one sub-model (shipping_*) are all set or all null.
	groups := map[string][]string{}
	for k, p := range prefixGroups(props, nil) {
		groups[p] = append(groups[p], k)
	}
	for _, p := range sortedKeys(groups) {
		ks := groups[p]
		sort.Strings(ks)
		set := 0
		for _, k := range ks {
			if out[k] != nil {
				set++
			}
		}
		for _, k := range ks {
			if set > 0 && out[k] == nil {
				ps, _ := props[k].(map[string]any)
				out[k] = g.value(c, k, nonNull(ps))
			}
		}
	}
	if _, guest := out["guest_name"]; guest {
		linked := out["user"] != nil || out["user_id"] != nil
		user, _ := out["user"].(map[string]any)
		for _, k := range sortedKeys(out) {
			switch {
			case !strings.HasPrefix(k, "guest_"):
			case linked && nullable(k):
				out[k] = nil
			case !linked && out[k] == nil:
				out[k] = g.str(c, k, map[string]any{"type": "string"})
			}
		}
		if !linked {
			for _, k := range []string{"name", "role", "avatar_url"} {
				if _, ok := out[k]; ok {
					out[k] = out["guest_"+k]
				}
			}
		} else if user != nil {
			if _, ok := out["name"]; ok && user["username"] != nil {
				out["name"] = user["username"]
			}
			if _, ok := out["avatar_url"]; ok {
				out["avatar_url"] = user["avatar_url"]
			}
		}
	} else if user, ok := out["user"].(map[string]any); ok && c.kind == entityContent && user["username"] != nil {
		if _, ok := out["name"]; ok {
			out["name"] = user["username"]
		}
	}
	switch c.kind {
	case entityCatalog:
		name, _ := out["name"].(string)
		if name == "" {
			name, _ = out["title"].(string)
		}
		if name == "" {
			return
		}
		if d, ok := out["description"].(string); ok && d != "" {
			out["description"] = g.productDescription(c.r, name)
		}
		for _, k := range []string{"image_url", "image", "thumbnail_url", "photo_url"} {
			if v, ok := out[k].(string); ok && v != "" {
				out[k] = g.imagePath(c, props[k], slug(name))
			}
		}
	case entityContent:
		rating, ok := num(out["rating"])
		if !ok {
			rating, ok = num(out["stars"])
		}
		if !ok {
			return
		}
		review := out["product_id"] != nil || out["product"] != nil || out["title"] != nil
		if review && nullable("image_url") && c.r.IntN(5) != 0 {
			out["image_url"] = nil // few reviewers upload a photo
		}
		title, body := g.reviewText(c.r, int(rating))
		if !review {
			body = g.testimonial(c.r)
			if rating < 4 {
				out["rating"] = int64(4 + c.r.IntN(2))
			}
		}
		for _, k := range []string{"content", "body", "comment", "text"} {
			if v, ok := out[k].(string); ok && v != "" {
				out[k] = body
			}
		}
		if v, ok := out["title"].(string); ok && v != "" {
			out["title"] = title
		}
	}
}

// imagePath names a product picture after the product, under the directory
// and with the extension of the schema's example when it gives one.
func (g *gen) imagePath(c *genCtx, raw any, name string) string {
	dir, ext := "/static/products/", ".png"
	if c.res != nil && c.res.parent == nil {
		dir = "/static/" + c.res.name + "/"
	}
	if ex, ok := example(raw).(string); ok {
		if i := strings.LastIndex(ex, "/"); i >= 0 {
			dir = ex[:i+1]
		}
		if j := strings.LastIndex(ex, "."); j > strings.LastIndex(ex, "/") {
			ext = ex[j:]
		}
	}
	return dir + name + ext
}

// nonNull returns the first non-null option of a nullable schema.
func nonNull(sc map[string]any) map[string]any {
	xs, _ := sc["anyOf"].([]any)
	for _, x := range xs {
		if m, _ := x.(map[string]any); m != nil && m["type"] != "null" {
			return m
		}
	}
	return sc
}

// example returns one of the values a schema gives as example, or nil.
func example(raw any) any {
	sc, _ := raw.(map[string]any)
	for _, k := range []string{"anyOf", "oneOf"} {
		xs, _ := sc[k].([]any)
		for _, x := range xs {
			if v := example(x); v != nil {
				return v
			}
		}
	}
	if xs, ok := sc["examples"].([]any); ok && len(xs) > 0 {
		return xs[0]
	}
	return sc["example"]
}

// merge flattens allOf into one object schema.
func (g *gen) merge(sc map[string]any) map[string]any {
	all, ok := sc["allOf"].([]any)
	if !ok {
		return sc
	}
	props := map[string]any{}
	for _, x := range all {
		m, _ := x.(map[string]any)
		if r := refName(m); r != "" && m["$ref"] != nil {
			m = g.s.schema(r)
		}
		m = g.merge(m)
		if p, ok := m["properties"].(map[string]any); ok {
			for k, v := range p {
				props[k] = v
			}
		}
	}
	return map[string]any{"type": "object", "properties": props}
}

func (g *gen) value(c *genCtx, name string, sc map[string]any) any {
	if sc == nil || c.depth > 4 {
		return nil
	}
	if ref, ok := sc["$ref"].(string); ok {
		rn := strings.TrimPrefix(ref, "#/components/schemas/")
		if res := g.bySchema[rn]; res != nil && c.depth < 3 {
			full := g.itemAt(res, g.linkID(res, c.r), c.depth+1)
			if rn == res.schema {
				return full
			}
			return project(full, g.s.props(rn))
		}
		sub := g.s.schema(rn)
		if _, obj := sub["properties"]; !obj {
			return g.value(&genCtx{r: c.r, depth: c.depth + 1, res: c.res, kind: c.kind, first: c.first, last: c.last, loc: c.loc, created: c.created}, name, sub)
		}
		return g.value(g.nested(c, rn), name, sub)
	}
	if enum, ok := sc["enum"].([]any); ok && len(enum) > 0 {
		if strings.Contains(strings.ToLower(name), "role") {
			return pickRole(c.r, enum)
		}
		return enum[c.r.IntN(len(enum))]
	}
	for _, k := range []string{"anyOf", "oneOf"} {
		xs, ok := sc[k].([]any)
		if !ok {
			continue
		}
		var opts []map[string]any
		null := false
		for _, x := range xs {
			m, _ := x.(map[string]any)
			if m["type"] == "null" {
				null = true
				continue
			}
			opts = append(opts, m)
		}
		nulls := 5
		if c.kind == entityCatalog {
			nulls = 40 // catalogue rows are filled in by staff
		}
		if len(opts) == 0 || (null && c.r.IntN(nulls) == 0) {
			return nil
		}
		return g.value(c, name, opts[0])
	}
	if _, ok := sc["allOf"]; ok {
		return g.object(g.nested(c, ""), sc)
	}
	if strings.HasSuffix(name, "_id") {
		if res := g.bySingular[strings.TrimSuffix(name, "_id")]; res != nil && res.uuid == (sc["type"] == "string") {
			return g.linkID(res, c.r)
		}
	}
	switch sc["type"] {
	case "string":
		return clampLen(g.str(c, name, sc), sc)
	case "integer":
		return g.integer(c, name, sc)
	case "number":
		return g.number(c, name)
	case "boolean":
		return g.boolean(c, name)
	case "array":
		items, _ := sc["items"].(map[string]any)
		n := 1 + c.r.IntN(3)
		out := make([]any, n)
		for i := range out {
			out[i] = g.value(c, singular(name), items)
		}
		return out
	case "null":
		return nil
	}
	if _, ok := sc["properties"]; ok || sc["type"] == "object" {
		return g.object(g.nested(c, ""), sc)
	}
	return pick(c.r, labels)
}

func (g *gen) str(c *genCtx, name string, sc map[string]any) string {
	r := c.r
	n := strings.ToLower(name)
	switch sc["format"] {
	case "uuid":
		return randUUID(r)
	case "date-time":
		return pyTime(c.event(name))
	case "date":
		return c.event(name).Format("2006-01-02")
	case "email":
		return g.email(c)
	case "uri", "url":
		return "https://" + g.w.domain + "/" + randStr(r, 10, lowerAlnum)
	case "ipv4":
		return fmt.Sprintf("10.%d.%d.%d", r.IntN(256), r.IntN(256), 1+r.IntN(254))
	}
	if ex, ok := example(sc).(string); ok && vocabField(n) {
		if xs, ok := sc["examples"].([]any); ok && len(xs) > 1 {
			if v, ok := pick(r, xs).(string); ok {
				return v
			}
		}
		return ex
	}
	switch {
	case strings.Contains(n, "email"):
		return g.email(c)
	case n == "username" || n == "user_name" || n == "login":
		f, l := c.person()
		return strings.ToLower(pick(r, []string{f + l, f + "_" + l, f[:1] + l, f + "." + l, f + "_" + l[:1]})) + digitsMaybe(r)
	case strings.HasSuffix(n, "first_name") || n == "firstname" || n == "given_name":
		f, _ := c.person()
		return f
	case strings.HasSuffix(n, "last_name") || n == "lastname" || n == "family_name" || n == "surname":
		_, l := c.person()
		return l
	case n == "product_name" || (n == "name" || n == "title") && c.kind == entityCatalog:
		return g.productName(r)
	case strings.Contains(n, "guest_name") || n == "full_name" || n == "display_name" || n == "author" || n == "customer_name" ||
		n == "name" && (c.kind == entityPerson || c.kind == entityContent || c.kind == entityOrder):
		f, l := c.person()
		return f + " " + l
	case n == "name" || n == "label":
		return pick(r, labels)
	case strings.Contains(n, "password"):
		return bcrypt(r)
	case strings.HasSuffix(n, "avatar_url"):
		f, _ := c.person()
		return "/static/avatars/" + strings.ToLower(f) + ".png"
	case strings.Contains(n, "image") || strings.HasSuffix(n, "photo") || strings.HasSuffix(n, "photo_url") || strings.HasSuffix(n, "thumbnail_url"):
		if c.kind == entityCatalog {
			return g.imagePath(c, sc, slug(g.productName(r)))
		}
		return "/static/uploads/" + randStr(r, 16, "0123456789abcdef") + ".jpg"
	case strings.HasSuffix(n, "url") || strings.HasSuffix(n, "link") || n == "website":
		return "https://" + g.w.domain + "/" + randStr(r, 8, lowerAlnum)
	case n == "description" && c.kind == entityCatalog:
		return g.productDescription(r, g.productName(r))
	case n == "bio" || n == "about":
		return g.bio(r)
	case (n == "body" || n == "content" || n == "text") && c.res != nil && c.res.name == "replies":
		return fill(pick(r, []string{"Thank you so much for the kind words!", "Sorry to hear that! We've sent you a replacement.", "Thanks for shopping with us, see you soon!",
			"We're glad the {noun} arrived safely!", "Thanks for the feedback, we've passed it on to the team.", "Agreed, this one is my favourite too!"}), "noun", g.noun())
	case (n == "content" || n == "body" || n == "comment" || n == "text" || n == "review") && c.kind == entityContent:
		_, body := g.reviewText(r, 4)
		return body
	case n == "description" || n == "content" || n == "body" || n == "comment" || n == "message" || n == "notes" || n == "note" || n == "text" || n == "reason":
		return note(r)
	case n == "title" && c.kind == entityContent:
		title, _ := g.reviewText(r, 4)
		return title
	case n == "title" || n == "subject" || n == "headline":
		return strings.TrimSuffix(note(r), ".")
	case strings.Contains(n, "color") || strings.Contains(n, "colour"):
		return pick(r, colors)
	case strings.Contains(n, "material"):
		return pick(r, materials)
	case n == "size":
		return pick(r, sizes)
	case strings.Contains(n, "phone") || strings.Contains(n, "mobile"):
		return c.locale().phone
	case strings.HasSuffix(n, "ip_address"):
		return fmt.Sprintf("%d.%d.%d.%d", 23+r.IntN(180), r.IntN(256), r.IntN(256), 1+r.IntN(254))
	case strings.Contains(n, "address") || strings.Contains(n, "street"):
		return c.locale().street
	case strings.Contains(n, "city") || strings.Contains(n, "town"):
		return c.locale().city
	case strings.Contains(n, "zip") || strings.Contains(n, "postal") || strings.Contains(n, "postcode"):
		return c.locale().zip
	case strings.Contains(n, "country"):
		if m, ok := num(sc["maxLength"]); strings.HasSuffix(n, "_code") || ok && m <= 3 {
			return c.locale().code
		}
		return c.locale().country
	case n == "state" || n == "region" || n == "province" || strings.HasSuffix(n, "_state") && !strings.Contains(n, "status"):
		return c.locale().state
	case strings.Contains(n, "status"):
		return pick(r, []string{"pending", "paid", "processing", "shipped", "delivered", "delivered", "delivered", "cancelled", "refunded"})
	case n == "tracking_number" || n == "tracking_code":
		return randStr(r, 12, "0123456789")
	case n == "order_number":
		return "ORD-" + randStr(r, 8, "0123456789")
	case n == "payment_method":
		return pick(r, []string{"card", "card", "card", "paypal", "bank_transfer"})
	case strings.Contains(n, "method"):
		return pick(r, []string{"standard", "standard", "standard", "express", "overnight"})
	case n == "role" || strings.HasSuffix(n, "_role"):
		if n == "role" && c.kind == entityPerson {
			return pickRole(r, []any{"user", "admin"}).(string)
		}
		return pick(r, []string{"Verified Buyer", "Collector", "Gift Shopper", "Long-time Customer", "Store Regular", titleWords(g.noun()) + " Lover", titleWords(g.noun()) + " Lover"})
	case n == "code" || strings.Contains(n, "coupon") || strings.Contains(n, "voucher"):
		return pick(r, []string{"WELCOME", "SPRING", "SUMMER", "HOLIDAY", "VIP", "BATHTIME", "FRIENDS", "THANKYOU"}) + strconv.Itoa(5*(1+r.IntN(10)))
	case strings.Contains(n, "token") || strings.Contains(n, "secret") || strings.HasSuffix(n, "hash"):
		return g.seed.core(g.w.tag, randStr(r, 40, mixedAlnum))
	case strings.Contains(n, "currency"):
		return "USD"
	case strings.HasSuffix(n, "ip") || strings.Contains(n, "ip_address"):
		return fmt.Sprintf("%d.%d.%d.%d", 23+r.IntN(180), r.IntN(256), r.IntN(256), 1+r.IntN(254))
	case strings.Contains(n, "sku"):
		return fmt.Sprintf("%s-%05d", strings.ToUpper(g.w.slug[:min(3, len(g.w.slug))]), r.IntN(100000))
	case strings.HasSuffix(n, "_at") || strings.HasSuffix(n, "date") || strings.Contains(n, "time") || strings.Contains(n, "delivery"):
		return pyTime(c.event(name))
	}
	if ex, ok := example(sc).(string); ok {
		return ex
	}
	return pick(r, labels)
}

// vocabField reports whether a string field takes its values from a small
// vocabulary, where a schema example is a better source than ours.
func vocabField(n string) bool {
	for _, k := range []string{"color", "colour", "material", "size", "category", "type", "status", "role", "currency", "country", "brand", "unit", "kind", "method"} {
		if strings.Contains(n, k) {
			return true
		}
	}
	return false
}

// emailDomains are the public mail domains of a generated address.
// CLEWLESS_EMAIL_DOMAINS adds more, comma-separated. The public default
// is a reserved example domain.
func emailDomains() []string {
	domains := []string{"example.com", "example.com", "yahoo.com", "outlook.com", "hotmail.com", "icloud.com", "proton.me"}
	extra := os.Getenv("CLEWLESS_EMAIL_DOMAINS")
	if extra == "" {
		return domains
	}
	for _, part := range strings.Split(extra, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			domains = append(domains, part)
		}
	}
	return domains
}

func (g *gen) email(c *genCtx) string {
	f, l := c.person()
	r := c.r
	local := strings.ToLower(pick(r, []string{f + "." + l, f + l, f[:1] + l, f + "_" + l})) + digitsMaybe(r)
	return local + "@" + pick(r, emailDomains())
}

func digitsMaybe(r *rand.Rand) string {
	if r.IntN(3) == 0 {
		return ""
	}
	return strconv.Itoa(r.IntN(100))
}

func (g *gen) integer(c *genCtx, name string, sc map[string]any) int64 {
	r := c.r
	n := strings.ToLower(name)
	lo, hi := int64(0), int64(999)
	switch {
	case strings.Contains(n, "stock") || strings.Contains(n, "inventory"):
		lo, hi = 0, 150
	case strings.Contains(n, "quantity") || n == "qty":
		lo, hi = 1, 4
	case strings.Contains(n, "rating") || strings.Contains(n, "stars"):
		lo, hi = 1, 5
	case strings.Contains(n, "count") || strings.HasPrefix(n, "total_") || strings.HasPrefix(n, "num_"):
		lo, hi = 0, 40
	case strings.Contains(n, "year"):
		lo, hi = 2019, 2026
	}
	if v, ok := num(sc["minimum"]); ok && int64(v) > lo {
		lo = int64(v)
	}
	if v, ok := num(sc["maximum"]); ok && int64(v) < hi {
		hi = int64(v)
	}
	if hi < lo {
		hi = lo
	}
	return lo + r.Int64N(hi-lo+1)
}

func (g *gen) number(c *genCtx, name string) pyFloat {
	r := c.r
	n := strings.ToLower(name)
	switch {
	case strings.Contains(n, "price") || strings.Contains(n, "total") || strings.Contains(n, "amount"):
		return pyFloat(float64(6+r.IntN(25)) + pick(r, []float64{0.99, 0.99, 0.99, 0.49, 0.95}))
	case strings.Contains(n, "cost") || strings.Contains(n, "fee"):
		return pyFloat(pick(r, []float64{0, 5.99, 5.99, 9.99, 14.99, 24.99}))
	case strings.Contains(n, "credit") || strings.Contains(n, "balance"):
		if r.IntN(3) != 0 {
			return 0
		}
		return pyFloat(float64(5 * (1 + r.IntN(40))))
	case strings.Contains(n, "rating"):
		return pyFloat(math.Round((1+r.Float64()*4)*10) / 10)
	}
	return pyFloat(math.Round(r.Float64()*10000) / 100)
}

func (g *gen) boolean(c *genCtx, name string) bool {
	n := strings.ToLower(name)
	pct := 50
	switch {
	case strings.Contains(n, "featured"):
		pct = 25
	case strings.Contains(n, "totp") || strings.Contains(n, "mfa") || strings.Contains(n, "2fa"):
		pct = 15
	case strings.Contains(n, "deleted") && strings.HasPrefix(n, "is_"):
		pct = 3
	case strings.Contains(n, "can_") || strings.Contains(n, "active") || strings.Contains(n, "enabled") || strings.Contains(n, "verified"):
		pct = 90
	}
	return c.r.IntN(100) < pct
}

// fixTotal makes order-like objects add up: total = sum(items) + shipping.
func fixTotal(o map[string]any) {
	items, ok := o["items"].([]any)
	if !ok {
		return
	}
	sum := 0.0
	for _, it := range items {
		m, _ := it.(map[string]any)
		p, ok1 := num(m["price"])
		q, ok2 := num(m["quantity"])
		if !ok1 || !ok2 {
			return
		}
		sum += p * q
	}
	if s, ok := num(o["shipping_cost"]); ok {
		sum += s
	}
	for _, k := range []string{"total_price", "total", "total_amount", "amount"} {
		if _, ok := o[k]; ok {
			o[k] = pyFloat(math.Round(sum*100) / 100)
		}
	}
}

func project(full map[string]any, props map[string]any) map[string]any {
	out := make(map[string]any, len(props))
	for k := range props {
		out[k] = full[k]
	}
	return out
}

func num(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case pyFloat:
		return float64(x), true
	case int64:
		return float64(x), true
	case int:
		return float64(x), true
	}
	return 0, false
}

func clampLen(s string, sc map[string]any) string {
	if m, ok := num(sc["maxLength"]); ok && len(s) > int(m) && m > 0 {
		s = s[:int(m)]
	}
	if m, ok := num(sc["minLength"]); ok {
		for len(s) < int(m) {
			s += "x"
		}
	}
	return s
}
