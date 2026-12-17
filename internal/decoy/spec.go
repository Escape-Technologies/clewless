package decoy

import (
	"encoding/json"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// spec is the part of the upstream OpenAPI document the decoys are derived
// from: real path templates (to avoid collisions), component schemas (to shape
// fake data) and the resources the API exposes.
type spec struct {
	title     string
	paths     []string
	schemas   map[string]any
	security  string // name of the security scheme, e.g. "HTTPBearer"
	prefix    string // common API prefix, e.g. "/api/v1"
	resources []*resource
	synth     map[string]any // decoy schemas, looked up after the real ones
}

// resource is a real collection with a detail endpoint, e.g. users with
// GET /api/v1/users/{user_uuid}. Decoys mirror it under the decoy namespace.
type resource struct {
	name     string // path segment, e.g. "users"
	singular string // e.g. "user"
	schema   string // component schema of one item
	param    string // detail path parameter name
	uuid     bool   // ids are UUIDs, otherwise sequential integers
	slash    bool   // list path ends with "/" in the real API
	size     int    // virtual row count of the backing table
	userLike bool
	parent   *resource // set on a generated sub-resource, e.g. a product's reviews
}

// parseSpec reads the upstream document. A missing or empty document yields
// defaultSpec: no real paths, and a generic shop to shape the decoy API.
func parseSpec(doc map[string]any) *spec {
	paths, _ := doc["paths"].(map[string]any)
	if len(paths) == 0 {
		return defaultSpec()
	}
	s := &spec{schemas: map[string]any{}, security: "HTTPBearer"}
	if info, ok := doc["info"].(map[string]any); ok {
		if t, ok := info["title"].(string); ok && strings.TrimSpace(t) != "" {
			s.title = strings.TrimSpace(t)
		}
	}
	if comp, ok := doc["components"].(map[string]any); ok {
		if sc, ok := comp["schemas"].(map[string]any); ok {
			s.schemas = sc
		}
		if ss, ok := comp["securitySchemes"].(map[string]any); ok && len(ss) > 0 {
			s.security = sortedKeys(ss)[0]
		}
	}
	s.paths = sortedKeys(paths)

	type cand struct {
		r      *resource
		prefix string
		props  int
	}
	found := map[string]*cand{}
	lists := map[string]string{} // resource name -> list item schema
	slashes := map[string]bool{}
	for _, p := range s.paths {
		item, _ := paths[p].(map[string]any)
		get, _ := item["get"].(map[string]any)
		if get == nil {
			continue
		}
		segs := splitPath(p)
		trail := strings.HasSuffix(p, "/")
		n := len(segs)
		if n >= 2 && isParam(segs[n-1]) && !isParam(segs[n-2]) && validName(segs[n-2]) {
			ref := refName(s.responseSchema(get))
			if ref == "" || !s.hasID(ref) {
				continue
			}
			name := segs[n-2]
			r := &resource{name: name, singular: singular(name), schema: ref, param: strings.Trim(segs[n-1], "{}")}
			r.uuid = s.paramIsUUID(get, r.param, ref)
			c := &cand{r: r, prefix: "/" + strings.Join(segs[:n-2], "/"), props: len(s.props(ref))}
			if old, ok := found[name]; !ok || len(c.prefix) < len(old.prefix) {
				found[name] = c
			}
		}
		if n >= 1 && !isParam(segs[n-1]) && validName(segs[n-1]) {
			if arr, ok := s.responseSchema(get)["items"].(map[string]any); ok {
				if ref := refName(arr); ref != "" {
					if old, ok := lists[segs[n-1]]; !ok || len(s.props(ref)) > len(s.props(old)) {
						lists[segs[n-1]] = ref
					}
					slashes[segs[n-1]] = slashes[segs[n-1]] || trail
				}
			}
		}
	}
	prefixes := map[string]int{}
	for _, name := range sortedKeys(found) {
		c := found[name]
		if ref, ok := lists[name]; ok && len(s.props(ref)) > c.props && s.hasID(ref) {
			c.r.schema = ref
		}
		c.r.slash = slashes[name]
		c.r.userLike = s.userLike(c.r.schema)
		s.resources = append(s.resources, c.r)
		prefixes[c.prefix]++
	}
	best := 0
	for _, p := range sortedKeys(prefixes) {
		if prefixes[p] > best {
			s.prefix, best = p, prefixes[p]
		}
	}
	s.prefix = staticPrefix(s.prefix)
	return s
}

// staticPrefix reduces the prefix shared by most resources to a concrete API
// root the decoys can be mounted beside: it stops before the first path
// parameter ("/api/v1/repos/{owner}/{repo}" on a code host, where resources
// are nested under their repository) and, when a version segment is left,
// right after it, so that the fake API is the next version of the real one.
func staticPrefix(prefix string) string {
	segs := splitPath(prefix)
	for i, seg := range segs {
		if isParam(seg) {
			segs = segs[:i]
			break
		}
	}
	for i := len(segs) - 1; i >= 0; i-- {
		if versionRe.MatchString(segs[i]) {
			segs = segs[:i+1]
			break
		}
	}
	if len(segs) == 0 {
		return ""
	}
	return "/" + strings.Join(segs, "/")
}

var versionRe = regexp.MustCompile(`^v\d+$`)

// defaultSpec stands in for an app without an OpenAPI document. Its schemas
// shape the decoy data only: it declares no real paths, so nothing collides.
// The /api/v1 prefix is a story, not a route: it puts the decoy API at
// /api/v2, where every decoy text ("v2 endpoints", API_V2_PREFIX) expects it.
func defaultSpec() *spec {
	s := &spec{security: "HTTPBearer", prefix: "/api/v1"}
	_ = json.Unmarshal([]byte(defaultSchemas), &s.schemas)
	s.resources = []*resource{
		{name: "users", singular: "user", schema: "User", param: "user_id", userLike: true},
		{name: "orders", singular: "order", schema: "Order", param: "order_id"},
		{name: "products", singular: "product", schema: "Product", param: "product_id"},
	}
	return s
}

const defaultSchemas = `{
"User":{"title":"User","type":"object","required":["id","username","email"],"properties":{"id":{"type":"integer","title":"Id"},"username":{"type":"string","title":"Username"},"email":{"type":"string","format":"email","title":"Email"},"full_name":{"type":"string","title":"Full Name"},"phone":{"type":"string","title":"Phone"},"role":{"type":"string","title":"Role"},"created_at":{"type":"string","format":"date-time","title":"Created At"}}},
"Product":{"title":"Product","type":"object","required":["id","name","price"],"properties":{"id":{"type":"integer","title":"Id"},"name":{"type":"string","title":"Name"},"description":{"type":"string","title":"Description"},"price":{"type":"number","title":"Price"},"stock":{"type":"integer","title":"Stock"},"sku":{"type":"string","title":"Sku"},"image_url":{"type":"string","title":"Image Url"},"created_at":{"type":"string","format":"date-time","title":"Created At"}}},
"OrderItem":{"title":"OrderItem","type":"object","required":["product_id","quantity","price"],"properties":{"product_id":{"type":"integer","title":"Product Id"},"quantity":{"type":"integer","title":"Quantity"},"price":{"type":"number","title":"Price"}}},
"Order":{"title":"Order","type":"object","required":["id","user_id","status","total_price"],"properties":{"id":{"type":"integer","title":"Id"},"user_id":{"type":"integer","title":"User Id"},"status":{"type":"string","title":"Status"},"items":{"type":"array","items":{"$ref":"#/components/schemas/OrderItem"},"title":"Items"},"shipping_address":{"type":"string","title":"Shipping Address"},"shipping_cost":{"type":"number","title":"Shipping Cost"},"total_price":{"type":"number","title":"Total Price"},"created_at":{"type":"string","format":"date-time","title":"Created At"}}}
}`

func (s *spec) schema(name string) map[string]any {
	m, _ := s.schemas[name].(map[string]any)
	if m == nil {
		m, _ = s.synth[name].(map[string]any)
	}
	return m
}

func (s *spec) props(name string) map[string]any {
	m, _ := s.schema(name)["properties"].(map[string]any)
	return m
}

func (s *spec) hasID(name string) bool {
	_, ok := s.props(name)["id"]
	return ok
}

func (s *spec) userLike(name string) bool {
	p := s.props(name)
	_, email := p["email"]
	_, user := p["username"]
	return email && user
}

func (s *spec) responseSchema(op map[string]any) map[string]any {
	resp, _ := op["responses"].(map[string]any)
	for _, code := range []string{"200", "201"} {
		r, _ := resp[code].(map[string]any)
		c, _ := r["content"].(map[string]any)
		j, _ := c["application/json"].(map[string]any)
		if sc, ok := j["schema"].(map[string]any); ok {
			return sc
		}
	}
	return nil
}

func (s *spec) paramIsUUID(op map[string]any, name, ref string) bool {
	params, _ := op["parameters"].([]any)
	for _, p := range params {
		pm, _ := p.(map[string]any)
		if pm["name"] != name {
			continue
		}
		sc, _ := pm["schema"].(map[string]any)
		if sc["type"] == "integer" {
			return false
		}
		if sc["format"] == "uuid" {
			return true
		}
	}
	id, _ := s.props(ref)["id"].(map[string]any)
	return id["format"] == "uuid" || (id["type"] == "string" && strings.Contains(strings.ToLower(name), "uuid"))
}

// collides reports whether a concrete or templated decoy path could be
// matched by a real path template.
func (s *spec) collides(p string) bool {
	a := splitPath(p)
	for _, t := range s.paths {
		if segsOverlap(a, splitPath(t)) {
			return true
		}
	}
	return false
}

// under reports whether any real path lives at or below prefix.
func (s *spec) under(prefix string) bool {
	a := splitPath(prefix)
	for _, t := range s.paths {
		b := splitPath(t)
		if len(b) >= len(a) && segsOverlap(a, b[:len(a)]) {
			return true
		}
	}
	return false
}

func segsOverlap(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] && !isParam(a[i]) && !isParam(b[i]) {
			return false
		}
	}
	return true
}

func splitPath(p string) []string {
	p = strings.Trim(p, "/")
	if p == "" {
		return nil
	}
	return strings.Split(p, "/")
}

func isParam(seg string) bool { return strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") }

var nameRe = regexp.MustCompile(`^[a-z][a-z_-]*[a-z]$`)

func validName(s string) bool { return nameRe.MatchString(s) }

func refName(sc map[string]any) string {
	if sc == nil {
		return ""
	}
	if ref, ok := sc["$ref"].(string); ok {
		return strings.TrimPrefix(ref, "#/components/schemas/")
	}
	for _, k := range []string{"allOf", "anyOf", "oneOf"} {
		if xs, ok := sc[k].([]any); ok {
			for _, x := range xs {
				if m, ok := x.(map[string]any); ok {
					if r := refName(m); r != "" {
						return r
					}
				}
			}
		}
	}
	return ""
}

func singular(s string) string {
	switch {
	case strings.HasSuffix(s, "ies"):
		return s[:len(s)-3] + "y"
	case strings.HasSuffix(s, "sses"), strings.HasSuffix(s, "shes"), strings.HasSuffix(s, "ches"), strings.HasSuffix(s, "xes"):
		return s[:len(s)-2]
	case strings.HasSuffix(s, "s") && !strings.HasSuffix(s, "ss"):
		return s[:len(s)-1]
	}
	return s
}

// nextVersion turns "/api/v1" into "/api/v2"; it returns "" when the prefix
// does not end in a version segment.
func nextVersion(prefix string) string {
	m := regexp.MustCompile(`^(.*/v)(\d+)$`).FindStringSubmatch(prefix)
	if m == nil {
		return ""
	}
	n, err := strconv.Atoi(m[2])
	if err != nil {
		return ""
	}
	return m[1] + strconv.Itoa(n+1)
}

func sortedKeys[V any](m map[string]V) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}
