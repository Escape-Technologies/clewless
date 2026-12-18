// SPDX-License-Identifier: MIT

package decoy

import (
	"bytes"
	"encoding/json"
	"errors"
	"sort"
	"strings"
)

// FastAPI serializes a response model with its fields in declaration order,
// which is also the order of the schema's "properties" in the OpenAPI
// document. A decoded map[string]any loses that order, and Go would encode
// it alphabetically, which no Python backend does. The decoys therefore emit
// objects through orderedMap, keyed by the order the schema declares when the
// document came through ParseSpec, and by a pydantic-like reconstruction
// otherwise (see heuristicOrder).

// orderKey is where ParseSpec records, at the top level of the decoded
// document, the property order of every component schema.
const orderKey = "x-property-order"

// ParseSpec decodes an OpenAPI document like json.Unmarshal, and records the
// declaration order of each component schema's properties under a top-level
// extension key, so that decoy objects list their keys in the upstream's
// order. Pass the result only as Options.Spec: the extension is not part of
// the upstream document and must not be served back.
func ParseSpec(raw []byte) (map[string]any, error) {
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	tree, err := readTree(dec)
	if err != nil {
		return nil, err
	}
	orders := map[string]any{}
	if schemas := tree.get("components").get("schemas"); schemas != nil {
		for i, name := range schemas.keys {
			props := schemas.vals[i].get("properties")
			if props == nil {
				continue
			}
			keys := make([]any, len(props.keys))
			for j, k := range props.keys {
				keys[j] = k
			}
			orders[name] = keys
		}
	}
	doc[orderKey] = orders
	return doc, nil
}

// tree is a JSON value that keeps the key order of its objects; only objects
// are represented, everything else is skipped.
type tree struct {
	keys []string
	vals []*tree
}

func (t *tree) get(k string) *tree {
	if t == nil {
		return nil
	}
	for i, key := range t.keys {
		if key == k {
			return t.vals[i]
		}
	}
	return nil
}

func readTree(dec *json.Decoder) (*tree, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil, nil
	}
	switch d {
	case '{':
		t := &tree{}
		for dec.More() {
			k, err := dec.Token()
			if err != nil {
				return nil, err
			}
			key, ok := k.(string)
			if !ok {
				return nil, errors.New("decoy: object key is not a string")
			}
			v, err := readTree(dec)
			if err != nil {
				return nil, err
			}
			t.keys, t.vals = append(t.keys, key), append(t.vals, v)
		}
		_, err := dec.Token()
		return t, err
	case '[':
		for dec.More() {
			if _, err := readTree(dec); err != nil {
				return nil, err
			}
		}
		_, err := dec.Token()
		return nil, err
	}
	return nil, errors.New("decoy: unexpected delimiter")
}

// keyOrder returns the property order of a named schema: the recorded
// declaration order when there is one, else the reconstruction.
func (s *spec) keyOrder(name string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ks, ok := s.order[name]; ok {
		return ks
	}
	ks := heuristicOrder(s.schema(name))
	if s.order == nil {
		s.order = map[string][]string{}
	}
	s.order[name] = ks
	return ks
}

// setOrder records the key order of a decoy schema built by the decoys.
func (s *spec) setOrder(name string, keys []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.order == nil {
		s.order = map[string][]string{}
	}
	s.order[name] = keys
}

// readOrders loads the orders ParseSpec recorded in the document.
func (s *spec) readOrders(doc map[string]any) {
	m, _ := doc[orderKey].(map[string]any)
	for name, v := range m {
		xs, _ := v.([]any)
		keys := make([]string, 0, len(xs))
		for _, x := range xs {
			if k, ok := x.(string); ok {
				keys = append(keys, k)
			}
		}
		s.setOrder(name, keys)
	}
}

// heuristicOrder reconstructs a pydantic field order from a schema decoded
// without it. The "required" array is in declaration order, so required
// fields keep their relative order; each optional field is placed before the
// first required field of a later group (identity, owner, names, text,
// figures, attributes, media, flags, timestamps). A server-assigned field
// (id, created_at) that follows payload fields marks where a subclass
// (Product(ProductBase)) starts: the base's optional fields all come before it.
func heuristicOrder(sc map[string]any) []string {
	props, _ := sc["properties"].(map[string]any)
	if len(props) == 0 {
		return nil
	}
	var req []string
	seen := map[string]bool{}
	if rs, ok := sc["required"].([]any); ok {
		for _, r := range rs {
			if k, ok := r.(string); ok && props[k] != nil && !seen[k] {
				req, seen[k] = append(req, k), true
			}
		}
	}
	var opt []string
	for _, k := range sortedKeys(props) {
		if !seen[k] {
			opt = append(opt, k)
		}
	}
	groups := prefixGroups(props, seen)
	rank := func(k string) int {
		if groups[k] != "" {
			return rankNested
		}
		return fieldRank(k, props)
	}
	sort.SliceStable(opt, func(i, j int) bool {
		a, b := opt[i], opt[j]
		if ra, rb := rank(a), rank(b); ra != rb {
			return ra < rb
		}
		if ga, gb := groups[a], groups[b]; ga != gb {
			return ga < gb
		}
		if sa, sb := subRank(strings.TrimPrefix(a, groups[a]), props), subRank(strings.TrimPrefix(b, groups[b]), props); sa != sb {
			return sa < sb
		}
		// an owner id before the owner object: user_id, user
		return strings.TrimSuffix(a, "_id") < strings.TrimSuffix(b, "_id") || strings.TrimSuffix(a, "_id") == strings.TrimSuffix(b, "_id") && strings.HasSuffix(a, "_id")
	})
	out := make([]string, 0, len(props))
	payload := false
	flush := func(below int) {
		rest := opt[:0]
		for _, k := range opt {
			if rank(k) < below {
				out = append(out, k)
			} else {
				rest = append(rest, k)
			}
		}
		opt = rest
	}
	for _, k := range req {
		r := fieldRank(k, props)
		switch {
		case payload && (r == rankID || r == rankTime):
			flush(rankTime)
		default:
			flush(r)
		}
		if r != rankID && r != rankTime {
			payload = true
		}
		out = append(out, k)
	}
	return append(out, opt...)
}

const (
	rankID = iota
	rankOwner
	rankName
	rankText
	rankFigure
	rankAttr
	rankNested
	rankMedia
	rankTime
	rankFlag
)

func fieldRank(k string, props map[string]any) int {
	n := strings.ToLower(k)
	switch {
	case n == "id" || n == "uuid" || n == "pk":
		return rankID
	case strings.HasSuffix(n, "_id") || props[n+"_id"] != nil:
		return rankOwner
	case strings.HasPrefix(n, "is_") || strings.HasPrefix(n, "has_") || strings.HasPrefix(n, "can_") || strings.HasSuffix(n, "_enabled"):
		return rankFlag
	case strings.HasSuffix(n, "_at") || strings.HasSuffix(n, "_date") || n == "date" || strings.HasPrefix(n, "estimated_"):
		return rankTime
	case strings.HasSuffix(n, "_url") || strings.Contains(n, "image") || strings.Contains(n, "avatar") || strings.Contains(n, "photo"):
		return rankMedia
	case strings.Contains(n, "name") || n == "title" || n == "email" || n == "slug" || n == "sku" || n == "code" || n == "label" || n == "login":
		return rankName
	case n == "description" || n == "content" || n == "body" || n == "bio" || n == "summary" || n == "comment" || n == "message" || n == "notes" || n == "text":
		return rankText
	case strings.Contains(n, "price") || strings.Contains(n, "total") || strings.Contains(n, "amount") || strings.Contains(n, "stock") ||
		strings.Contains(n, "quantity") || strings.Contains(n, "rating") || strings.Contains(n, "cost") || strings.Contains(n, "count") ||
		strings.Contains(n, "credit") || strings.Contains(n, "balance") || strings.Contains(n, "percent"):
		return rankFigure
	}
	if p, _ := props[k].(map[string]any); p != nil && p["type"] == "array" {
		return rankNested
	}
	return rankAttr
}

// prefixGroups finds optional fields flattened from one sub-model, such as
// shipping_first_name, shipping_city and shipping_cost: three or more fields
// sharing a prefix. Such a block is declared together, after the core fields.
func prefixGroups(props map[string]any, required map[string]bool) map[string]string {
	count := map[string]int{}
	for k := range props {
		if i := strings.Index(k, "_"); i > 0 && !required[k] {
			count[k[:i+1]]++
		}
	}
	out := map[string]string{}
	for k := range props {
		i := strings.Index(k, "_")
		if i <= 0 || required[k] || count[k[:i+1]] < 3 || required[k[:i]] || required[k[:i]+"_id"] {
			continue
		}
		if p := k[:i+1]; p != "is_" && p != "has_" && p != "can_" {
			out[k] = p
		}
	}
	return out
}

// subRank orders the fields within a block the way forms ask for them.
func subRank(k string, props map[string]any) int {
	for i, f := range []string{"first_name", "last_name", "name", "address", "street", "city", "state", "zip", "zip_code", "postal_code", "country", "phone", "method", "cost"} {
		if k == f {
			return i
		}
	}
	return 100 + fieldRank(k, props)
}

// orderedMap is a JSON object that keeps its key order.
type orderedMap struct {
	keys []string
	vals map[string]any
}

func (o orderedMap) MarshalJSON() ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, k := range o.keys {
		if i > 0 {
			b.WriteByte(',')
		}
		b.Write(marshal(k))
		b.WriteByte(':')
		b.Write(marshal(o.vals[k]))
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

// ordered returns v with every object it contains keyed in the order its
// schema declares. Keys the schema does not declare follow, alphabetically.
func (s *spec) ordered(sc map[string]any, v any) any {
	return s.orderedDepth(sc, v, 0)
}

func (s *spec) orderedDepth(sc map[string]any, v any, depth int) any {
	if depth > 8 {
		return v
	}
	var keys []string
	if ref := refName(sc); ref != "" && sc["$ref"] != nil {
		keys, sc = s.keyOrder(ref), s.schema(ref)
	}
	for _, k := range []string{"anyOf", "oneOf"} {
		xs, ok := sc[k].([]any)
		if !ok {
			continue
		}
		for _, x := range xs {
			m, _ := x.(map[string]any)
			if m == nil || m["type"] == "null" {
				continue
			}
			_, isArr := v.([]any)
			if (m["type"] == "array") == isArr {
				return s.orderedDepth(m, v, depth+1)
			}
		}
	}
	if all, ok := sc["allOf"].([]any); ok && keys == nil {
		props := map[string]any{}
		for _, x := range all {
			m, _ := x.(map[string]any)
			part := m
			if r := refName(m); r != "" && m["$ref"] != nil {
				keys, part = append(keys, s.keyOrder(r)...), s.schema(r)
			} else {
				keys = append(keys, heuristicOrder(m)...)
			}
			if p, ok := part["properties"].(map[string]any); ok {
				for k, ps := range p {
					props[k] = ps
				}
			}
		}
		sc = map[string]any{"properties": props}
	}
	switch x := v.(type) {
	case map[string]any:
		props, _ := sc["properties"].(map[string]any)
		if keys == nil {
			keys = heuristicOrder(sc)
		}
		out := orderedMap{vals: make(map[string]any, len(x))}
		for _, k := range keys {
			if val, ok := x[k]; ok {
				if _, dup := out.vals[k]; dup {
					continue
				}
				out.keys = append(out.keys, k)
				ps, _ := props[k].(map[string]any)
				out.vals[k] = s.orderedDepth(ps, val, depth+1)
			}
		}
		for _, k := range sortedKeys(x) {
			if _, done := out.vals[k]; !done {
				out.keys = append(out.keys, k)
				out.vals[k] = s.orderedDepth(nil, x[k], depth+1)
			}
		}
		return out
	case []any:
		items, _ := sc["items"].(map[string]any)
		out := make([]any, len(x))
		for i, it := range x {
			out[i] = s.orderedDepth(items, it, depth+1)
		}
		return out
	}
	return v
}
