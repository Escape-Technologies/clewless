// SPDX-License-Identifier: MIT

package decoy

import (
	"fmt"
	"math"
	"strings"
	"time"
)

// A view is how one API namespace shapes a resource. Every namespace reads
// the same underlying rows, so the same id names the same thing everywhere,
// but each has the shape its clients would get: the mobile API is trimmed,
// the internal one carries cost and operations fields, the legacy one keeps
// older field names and types, the next version renames and adds fields.
// The fields drive both the documented schema and the body, in one order.
type namespaceView struct {
	res    *resource // kept as is: the generator identifies resources by pointer
	ns     string
	schema string      // documented item schema
	fields []viewField // nil: the item schema's own fields
}

type viewField struct {
	name   string
	from   string         // source key in the generated row
	schema map[string]any // documented schema
	value  func(d *Decoys, row map[string]any, id, owner any) any
}

// flavor names the shape a namespace gives its resources.
func flavor(ns string) string {
	for _, f := range []string{"mobile", "internal", "legacy", "partner", "public", "staff", "reporting", "billing"} {
		if strings.Contains(ns, "/"+f+"/") || strings.HasSuffix(ns, "/"+f) {
			return f
		}
	}
	return "next"
}

func (d *Decoys) view(res *resource, ns string) namespaceView {
	v := namespaceView{res: res, ns: ns, schema: d.itemSchema(res)}
	if ns == d.base {
		return v
	}
	base := d.spec.props(v.schema)
	fl := flavor(ns)
	for _, k := range d.spec.keyOrder(v.schema) {
		ps, _ := base[k].(map[string]any)
		v.fields = append(v.fields, d.shape(fl, res, k, ps)...)
	}
	v.fields = append(v.fields, d.extraFields(fl, res, ns)...)
	seg := ns[strings.LastIndex(ns, "/")+1:]
	if fl == "next" || versionRe.MatchString(seg) && seg != "v1" { // /api/v3, /api/beta, /api/internal/v2
		v.fields = nextVersionFields(v.fields, res, ns)
	}
	props := map[string]any{}
	var keys []string
	for _, f := range v.fields {
		if _, dup := props[f.name]; dup {
			continue
		}
		props[f.name] = f.schema
		keys = append(keys, f.name)
	}
	var required []string
	original, _ := d.spec.schema(v.schema)["required"].([]any)
	for _, f := range v.fields {
		for _, key := range original {
			if key == f.from && f.from != "" && f.value == nil {
				required = append(required, f.name)
			}
		}
	}
	suffix := map[string]string{"next": "Next", "mobile": "Mobile", "internal": "Internal", "legacy": "Legacy", "partner": "Partner", "public": "Public", "staff": "Staff", "reporting": "Report", "billing": "Billing"}[fl]
	if versionRe.MatchString(seg) && seg != "v1" {
		suffix += strings.ToUpper(seg)
	}
	v.schema = d.addSchema(v.schema+suffix, obj(required, props))
	d.spec.setOrder(v.schema, keys)
	return v
}

func copyField(k string, ps map[string]any) viewField { return viewField{name: k, from: k, schema: ps} }

func isMoney(k string, ps map[string]any) bool {
	if !hasType(ps, "number") {
		return false
	}
	for _, m := range []string{"price", "total", "amount", "cost", "credit", "balance"} {
		if strings.Contains(k, m) {
			return true
		}
	}
	return false
}

func hasType(ps map[string]any, typ string) bool {
	if ps["type"] == typ {
		return true
	}
	xs, _ := ps["anyOf"].([]any)
	for _, x := range xs {
		if m, _ := x.(map[string]any); m["type"] == typ {
			return true
		}
	}
	return false
}

func isNested(ps map[string]any) bool {
	return ps["$ref"] != nil || hasType(ps, "array") || hasType(ps, "object") || refName(ps) != ""
}

func sensitive(k string) bool {
	for _, s := range []string{"email", "phone", "password", "token", "hash", "secret", "ip", "address", "zip", "street", "credit", "last_login", "role", "is_active", "reset", "totp", "can_"} {
		if strings.Contains(k, s) {
			return true
		}
	}
	return false
}

// shape maps one field of the item schema to the fields of a flavor.
func (d *Decoys) shape(fl string, res *resource, k string, ps map[string]any) []viewField {
	keep := []viewField{copyField(k, ps)}
	switch fl {
	case "mobile":
		switch {
		case k == "image_url":
			return []viewField{{name: "thumbnail_url", from: k, schema: ps}}
		case k == "id" || strings.HasSuffix(k, "_id") || k == "avatar_url":
			return keep
		}
		for _, m := range []string{"name", "title", "username", "price", "status", "rating", "stock", "total", "currency"} {
			if strings.Contains(k, m) && !isNested(ps) {
				return keep
			}
		}
		return nil
	case "public", "partner":
		if k != "id" && (sensitive(k) || strings.HasSuffix(k, "_id")) {
			return nil
		}
		if fl == "public" && isNested(ps) {
			return nil
		}
		return keep
	case "legacy":
		if isNested(ps) && refName(ps) != "" && d.spec.hasID(refName(ps)) {
			return nil // v1 only ever returned the foreign key
		}
		rename := map[string]string{"created_at": "created", "updated_at": "modified", "image_url": "image", "first_name": "firstname",
			"last_name": "lastname", "total_price": "total", "avatar_url": "avatar", "username": "login"}
		name := k
		if to, ok := rename[k]; ok {
			name = to
		} else if strings.HasPrefix(k, "is_") {
			name = strings.TrimPrefix(k, "is_")
		}
		f := viewField{name: name, from: k, schema: ps}
		switch {
		case strings.HasSuffix(k, "_at"):
			f.schema = map[string]any{"type": "string", "title": titleWords(name)}
			f.value = func(_ *Decoys, row map[string]any, _, _ any) any {
				if s, ok := row[k].(string); ok {
					if t, err := time.Parse("2006-01-02T15:04:05.999999", s); err == nil {
						return t.Format("2006-01-02 15:04:05")
					}
				}
				return row[k]
			}
		case isMoney(k, ps):
			// a Decimal, as the old serializer wrote it
			f.schema = map[string]any{"anyOf": []any{map[string]any{"type": "string"}, map[string]any{"type": "null"}}, "title": titleWords(name)}
			f.value = func(_ *Decoys, row map[string]any, _, _ any) any {
				if x, ok := num(row[k]); ok {
					return fmt.Sprintf("%.2f", x)
				}
				return nil
			}
		}
		return []viewField{f}
	case "reporting":
		if hasType(ps, "array") {
			return []viewField{{name: singular(k) + "_count", schema: integer(titleWords(singular(k) + "_count")), value: func(_ *Decoys, row map[string]any, _, _ any) any {
				xs, _ := row[k].([]any)
				return len(xs)
			}}}
		}
		if isNested(ps) || strings.Contains(k, "password") || strings.Contains(k, "token") {
			return nil
		}
		return keep
	case "billing":
		if isMoney(k, ps) {
			return append(keep, viewField{name: k + "_cents", schema: nullable(integer(titleWords(k + "_cents"))), value: func(_ *Decoys, row map[string]any, _, _ any) any {
				if x, ok := num(row[k]); ok {
					return int64(math.Round(x * 100))
				}
				return nil
			}})
		}
		if k == "id" || strings.HasSuffix(k, "_id") || k == "status" || strings.HasSuffix(k, "_at") || strings.Contains(k, "name") || k == "email" || k == "currency" {
			return keep
		}
		return nil
	}
	return keep
}

// extraFields are the fields a flavor adds to every resource.
func (d *Decoys) extraFields(fl string, res *resource, ns string) []viewField {
	ref := func(prefix string, n int, upper bool) func(*Decoys, map[string]any, any, any) any {
		return func(d *Decoys, _ map[string]any, id, owner any) any {
			h := d.seed.hex(n, "view", ns, res.name, idString(owner), idString(id))
			if upper {
				h = strings.ToUpper(h)
			}
			return prefix + h
		}
	}
	pickOf := func(label string, xs ...string) func(*Decoys, map[string]any, any, any) any {
		return func(d *Decoys, _ map[string]any, id, owner any) any {
			return pick(d.seed.rng("view", label, ns, res.name, idString(owner), idString(id)), xs)
		}
	}
	rng := func(d *Decoys, label string, id, owner any) func(int) int {
		return d.seed.rng("view", label, ns, res.name, idString(owner), idString(id)).IntN
	}
	money := func(of string, lo, hi float64) func(*Decoys, map[string]any, any, any) any {
		return func(d *Decoys, row map[string]any, id, owner any) any {
			x, ok := num(row[of])
			if !ok {
				return nil
			}
			f := lo + (hi-lo)*float64(rng(d, of, id, owner)(1000))/1000
			return pyFloat(math.Round(x*f*100) / 100)
		}
	}
	date := func(label string, back time.Duration) func(*Decoys, map[string]any, any, any) any {
		return func(d *Decoys, _ map[string]any, id, owner any) any {
			ago := time.Duration(rng(d, label, id, owner)(int(back / time.Microsecond)))
			return pyTime(d.world.anchor.Add(-ago * time.Microsecond))
		}
	}
	typ := func(t string) map[string]any { return map[string]any{"type": t} }
	f := func(name string, sc map[string]any, v func(*Decoys, map[string]any, any, any) any) viewField {
		sc["title"] = titleWords(name)
		return viewField{name: name, schema: sc, value: v}
	}
	props := d.spec.props(d.itemSchema(res))
	price := ""
	for _, k := range []string{"price", "total_price", "total", "amount"} {
		if props[k] != nil {
			price = k
			break
		}
	}
	switch fl {
	case "mobile":
		return []viewField{f("sync_tag", str(""), ref("", 12, false))}
	case "public":
		return []viewField{f("public_id", str(""), ref("pub_", 12, false))}
	case "partner":
		return []viewField{f("external_ref", str(""), ref("EXT-", 10, true))}
	case "legacy":
		return []viewField{f("record_no", str(""), func(_ *Decoys, _ map[string]any, id, _ any) any { return idString(id) })}
	case "reporting":
		return []viewField{f("snapshot_id", str(""), ref("snap_", 10, false)), f("snapshot_at", map[string]any{"type": "string", "format": "date-time"}, date("snapshot", 24*time.Hour))}
	case "billing":
		return []viewField{f("ledger_ref", str(""), ref("LGR-", 8, true)), f("currency", str(""), func(*Decoys, map[string]any, any, any) any { return "USD" })}
	case "staff":
		return []viewField{
			f("assigned_team", str(""), pickOf("team", "Fulfilment", "Customer Care", "Catalog", "Trust & Safety", "Finance Ops")),
			f("last_reviewed_at", map[string]any{"type": "string", "format": "date-time"}, date("reviewed", 60*24*time.Hour)),
		}
	case "internal":
		switch res.kind {
		case entityCatalog:
			out := []viewField{
				f("supplier", str(""), pickOf("supplier", "Shenzhen Joy Toys Co.", "Ningbo Rubber Works", "Bath & Bubble Ltd.", "Dongguan Vinyl Crafts")),
				f("bin_location", str(""), func(d *Decoys, _ map[string]any, id, owner any) any {
					n := rng(d, "bin", id, owner)
					return fmt.Sprintf("%c-%02d-%d", 'A'+n(8), 1+n(30), 1+n(5))
				}),
				f("reorder_level", typ("integer"), func(d *Decoys, _ map[string]any, id, owner any) any { return 10 + rng(d, "reorder", id, owner)(30) }),
			}
			if price != "" {
				out = append([]viewField{f("cost_price", typ("number"), money(price, 0.25, 0.45))}, out...)
			}
			return out
		case entityPerson:
			return []viewField{
				f("crm_id", str(""), ref("CRM-", 6, true)),
				f("risk_score", typ("integer"), func(d *Decoys, _ map[string]any, id, owner any) any { return rng(d, "risk", id, owner)(35) }),
				f("marketing_opt_in", typ("boolean"), func(d *Decoys, _ map[string]any, id, owner any) any { return rng(d, "optin", id, owner)(3) != 0 }),
			}
		case entityOrder:
			out := []viewField{
				f("fulfillment_center", str(""), pickOf("fc", "FC-AUS1", "FC-RNO2", "FC-EWR1", "FC-DUB1")),
				f("fraud_score", typ("number"), func(d *Decoys, _ map[string]any, id, owner any) any {
					return pyFloat(float64(rng(d, "fraud", id, owner)(400)) / 1000)
				}),
				f("payment_ref", str(""), ref("pi_3", 21, false)),
			}
			if price != "" {
				out = append([]viewField{f("cost_of_goods", typ("number"), money(price, 0.3, 0.5))}, out...)
			}
			return out
		case entityContent:
			return []viewField{
				f("moderation_status", str(""), pickOf("moderation", "approved", "approved", "approved", "approved", "pending", "flagged")),
				f("moderated_by", nullable(str("")), pickOf("moderator", "support", "support", "trust-safety")),
			}
		}
		return []viewField{f("cost_center", str(""), ref("CC-", 4, true)), f("updated_by", str(""), pickOf("updated_by", "support", "ops-bot", "catalog-sync"))}
	}
	return nil
}

// nextVersionFields turns a flavor into its next version: the image becomes a
// list, money becomes an object with its currency, and every resource gains
// updated_at and links.
func nextVersionFields(fields []viewField, res *resource, ns string) []viewField {
	var out []viewField
	hasUpdated := false
	for _, f := range fields {
		hasUpdated = hasUpdated || f.name == "updated_at"
	}
	for _, f := range fields {
		f := f
		switch {
		case f.name == "image_url" && f.value == nil:
			from := f.from
			out = append(out, viewField{name: "images", from: from, schema: map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "title": "Images"},
				value: func(_ *Decoys, row map[string]any, _, _ any) any {
					if s, ok := row[from].(string); ok {
						return []any{s}
					}
					return []any{}
				}})
			continue
		case f.name == "price" && f.value == nil && isMoney(f.name, f.schema):
			from := f.from
			out = append(out, viewField{name: "price", from: from, schema: map[string]any{"type": "object", "title": "Price", "properties": map[string]any{"amount": map[string]any{"type": "number", "title": "Amount"}, "currency": str("Currency")}, "required": []any{"amount", "currency"}},
				value: func(_ *Decoys, row map[string]any, _, _ any) any {
					return orderedMap{keys: []string{"amount", "currency"}, vals: map[string]any{"amount": row[from], "currency": "USD"}}
				}})
			continue
		}
		out = append(out, f)
		if f.name == "created_at" && !hasUpdated {
			hasUpdated = true
			out = append(out, viewField{name: "updated_at", schema: map[string]any{"type": "string", "format": "date-time", "title": "Updated At"},
				value: func(d *Decoys, row map[string]any, id, owner any) any {
					t, err := time.Parse("2006-01-02T15:04:05.999999", fmt.Sprint(row["created_at"]))
					if err != nil {
						return row["created_at"]
					}
					h := d.seed.rng("updated", ns, res.name, idString(owner), idString(id))
					return pyTime(t.Add(time.Duration(1+h.IntN(90*24)) * time.Hour))
				}})
		}
	}
	return append(out, viewField{name: "links", schema: map[string]any{"type": "object", "title": "Links", "properties": map[string]any{"self": str("Self")}, "required": []any{"self"}},
		value: func(_ *Decoys, _ map[string]any, id, owner any) any {
			p := ns
			if res.parent != nil {
				p += "/" + res.parent.name + "/" + idString(owner)
			}
			return orderedMap{keys: []string{"self"}, vals: map[string]any{"self": p + "/" + res.name + "/" + idString(id)}}
		}})
}

// item renders the row with the given id in this view, keys in order.
func (v namespaceView) item(d *Decoys, id, owner any) any {
	return v.render(d, own(v.res, d.gen.item(v.res, id), owner), id, owner)
}

func (v namespaceView) render(d *Decoys, row map[string]any, id, owner any) any {
	if v.fields == nil {
		return d.spec.ordered(ref(v.schema), row)
	}
	out := orderedMap{vals: map[string]any{}}
	for _, f := range v.fields {
		if _, dup := out.vals[f.name]; dup {
			continue
		}
		var val any
		if f.value != nil {
			val = f.value(d, row, id, owner)
		} else {
			val = d.spec.ordered(f.schema, row[f.from])
		}
		out.keys = append(out.keys, f.name)
		out.vals[f.name] = val
	}
	return out
}
