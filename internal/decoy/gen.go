package decoy

import (
	"fmt"
	"math"
	"math/rand/v2"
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
		r := seed.rng("size", res.name)
		switch {
		case res == g.search:
			res.size = 300 + r.IntN(900) // small enough to scan within the SQL budget
		case res.userLike:
			res.size = 9000 + r.IntN(9000)
		default:
			res.size = 20000 + r.IntN(40000)
		}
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
	c := &genCtx{r: g.seed.rng("item", key, idString(id)), depth: depth, res: res}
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
	first, last string
	created     time.Time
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
	return out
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
		if res := g.bySchema[rn]; res != nil && c.depth < 2 {
			full := g.itemAt(res, g.linkID(res, c.r), c.depth+1)
			if rn == res.schema {
				return full
			}
			return project(full, g.s.props(rn))
		}
		return g.value(&genCtx{r: c.r, depth: c.depth + 1, res: c.res, first: c.first, last: c.last}, name, g.s.schema(rn))
	}
	if enum, ok := sc["enum"].([]any); ok && len(enum) > 0 {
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
		if len(opts) == 0 || (null && c.r.IntN(5) == 0) {
			return nil
		}
		return g.value(c, name, opts[0])
	}
	if _, ok := sc["allOf"]; ok {
		return g.object(&genCtx{r: c.r, depth: c.depth + 1, res: c.res}, sc)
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
		return g.object(&genCtx{r: c.r, depth: c.depth + 1, res: c.res}, sc)
	}
	return pick(c.r, words)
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
	switch {
	case strings.Contains(n, "email"):
		return g.email(c)
	case n == "username" || n == "user_name" || n == "login":
		f, l := c.person()
		return strings.ToLower(pick(r, []string{f + l, f + "_" + l, f[:1] + l, f + "." + l})) + digitsMaybe(r)
	case strings.HasSuffix(n, "first_name") || n == "firstname" || n == "given_name":
		f, _ := c.person()
		return f
	case strings.HasSuffix(n, "last_name") || n == "lastname" || n == "family_name" || n == "surname":
		_, l := c.person()
		return l
	case n == "product_name" || ((n == "name" || n == "title") && c.res != nil && c.res == g.search):
		if !strings.Contains(g.w.slug, "duck") {
			return pick(r, []string{"Classic", "Standard", "Premium", "Essential", "Signature", "Original"}) + " " + g.w.noun + " " + strings.ToUpper(randStr(r, 4, lowerAlnum))
		}
		return pick(r, adjectives) + " " + pick(r, themes) + " " + g.w.noun
	case strings.Contains(n, "guest_name") || n == "full_name" || n == "author" || n == "customer_name" || n == "name":
		f, l := c.person()
		return f + " " + l
	case strings.Contains(n, "password"):
		return bcrypt(r)
	case strings.HasSuffix(n, "avatar_url"):
		return "/static/avatars/" + randStr(r, 16, "0123456789abcdef") + ".png"
	case strings.Contains(n, "image") || strings.HasSuffix(n, "photo"):
		return "/static/uploads/" + randStr(r, 16, "0123456789abcdef") + ".jpg"
	case strings.HasSuffix(n, "url") || strings.HasSuffix(n, "link") || n == "website":
		return "https://" + g.w.domain + "/" + randStr(r, 8, lowerAlnum)
	case n == "description" || n == "bio" || n == "content" || n == "body" || n == "comment" || n == "message" || n == "notes" || n == "text":
		return sentence(r, 8+r.IntN(14))
	case n == "title" || n == "subject" || n == "headline":
		return strings.TrimSuffix(sentence(r, 3+r.IntN(4)), ".")
	case strings.Contains(n, "color") || strings.Contains(n, "colour"):
		return pick(r, colors)
	case strings.Contains(n, "material"):
		return pick(r, materials)
	case n == "size":
		return pick(r, []string{"XS", "S", "M", "L", "XL", "Mini", "Standard", "Jumbo"})
	case strings.Contains(n, "phone") || strings.Contains(n, "mobile"):
		return fmt.Sprintf("+1-%03d-555-%04d", 200+r.IntN(700), r.IntN(10000))
	case strings.HasSuffix(n, "ip_address"):
		return fmt.Sprintf("%d.%d.%d.%d", 23+r.IntN(180), r.IntN(256), r.IntN(256), 1+r.IntN(254))
	case strings.Contains(n, "address") || strings.Contains(n, "street"):
		return fmt.Sprintf("%d %s %s", 1+r.IntN(9900), pick(r, lastNames), pick(r, []string{"Street", "Avenue", "Road", "Lane", "Boulevard", "Drive", "Court"}))
	case strings.Contains(n, "city") || strings.Contains(n, "town"):
		return pick(r, cities)
	case strings.Contains(n, "zip") || strings.Contains(n, "postal"):
		return fmt.Sprintf("%05d", 10000+r.IntN(89999))
	case strings.Contains(n, "country"):
		return pick(r, countries)
	case n == "state" || n == "region" || n == "province":
		return pick(r, []string{"CA", "NY", "TX", "WA", "IL", "MA", "FL", "OR", "CO", "GA"})
	case strings.Contains(n, "status"):
		return pick(r, []string{"pending", "paid", "processing", "shipped", "delivered", "delivered", "delivered", "cancelled", "refunded"})
	case n == "tracking_number" || n == "tracking_code":
		return randStr(r, 12, "0123456789")
	case n == "order_number":
		return "ORD-" + randStr(r, 8, "0123456789")
	case n == "payment_method":
		return pick(r, []string{"card", "paypal", "bank_transfer"})
	case strings.Contains(n, "method"):
		return pick(r, []string{"standard", "standard", "express", "overnight"})
	case n == "role" || strings.HasSuffix(n, "_role"):
		if n == "role" {
			return pick(r, []string{"user", "user", "user", "user", "admin"})
		}
		return pick(r, []string{"Verified buyer", "Collector", "Gift shopper", "Long-time customer", "Store regular"})
	case n == "code" || strings.Contains(n, "coupon") || strings.Contains(n, "voucher"):
		return strings.ToUpper(pick(r, words)) + strconv.Itoa(5*(1+r.IntN(10)))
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
	return strings.Join([]string{pick(r, words), pick(r, words)}, " ")
}

func (g *gen) email(c *genCtx) string {
	f, l := c.person()
	r := c.r
	local := strings.ToLower(pick(r, []string{f + "." + l, f + l, f[:1] + l, f + "_" + l})) + digitsMaybe(r)
	return local + "@" + pick(r, []string{"example.invalid", "example.invalid", "yahoo.com", "outlook.com", "hotmail.com", "icloud.com", "proton.me"})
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
		lo, hi = 0, 480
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
		return pyFloat(float64(4+r.IntN(80)) + pick(r, []float64{0.99, 0.99, 0.49, 0.95, 0}))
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

func sentence(r *rand.Rand, n int) string {
	ws := make([]string, n)
	for i := range ws {
		ws[i] = pick(r, words)
	}
	s := strings.Join(ws, " ") + "."
	return strings.ToUpper(s[:1]) + s[1:]
}

var words = []string{"quality", "great", "gift", "fast", "shipping", "love", "perfect", "value", "collection", "classic", "favorite", "really", "cute", "price", "order", "arrived", "soft", "bright", "kids", "desk", "office", "happy", "recommend", "friend", "birthday", "useful", "works", "durable", "packaging", "color", "size", "small", "large", "little", "detail", "paint", "smile", "fun", "nice", "every", "day", "again", "second", "store", "service", "support", "box", "limited", "edition", "rare"}

var adjectives = []string{"Classic", "Deluxe", "Vintage", "Premium", "Limited Edition", "Glow-in-the-Dark", "Squeaky", "Floating", "Collector's", "Mini", "Jumbo", "Handmade", "Retro", "Golden"}

var themes = []string{"Pirate", "Astronaut", "Ninja", "Viking", "Disco", "Wizard", "Royal", "Zombie", "Surfer", "Chef", "Doctor", "Firefighter", "Unicorn", "Robot", "Halloween", "Holiday", "Rainbow", "Neon", "Detective", "Rockstar", "Samurai", "Mermaid"}

var colors = []string{"yellow", "yellow", "red", "blue", "green", "pink", "purple", "orange", "black", "white", "gold", "silver", "rainbow"}

var materials = []string{"rubber", "rubber", "vinyl", "silicone", "plastic", "wood", "plush", "ceramic", "resin"}

var cities = []string{"Austin", "Seattle", "Portland", "Denver", "Boston", "Chicago", "San Diego", "Brooklyn", "Atlanta", "Phoenix", "Minneapolis", "Nashville", "Toronto", "London", "Paris", "Berlin", "Lyon", "Amsterdam"}

var countries = []string{"United States", "United States", "United States", "Canada", "United Kingdom", "France", "Germany", "Netherlands", "Australia"}
