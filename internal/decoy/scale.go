// SPDX-License-Identifier: MIT

package decoy

import (
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
)

// Scaling grows the decoy API until its documented operations reach
// Options.Ratio times the upstream's real ones: first app-shaped sub-resources
// of every real resource (/api/v2/products/{product_id}/reviews), then the
// same set under extra namespaces (/api/v3, then those in namespaces). Every
// generated route reuses the list and detail handlers.

const (
	minFake = 150  // documented decoy operations, whatever the upstream's size
	maxFake = 5000 // keeps the merged OpenAPI document and route matching reasonable

	noSpecOperations = 40 // assumed real operations when the upstream publishes no spec
)

// subVocab is the sub-resource vocabulary: the path segment, the singular
// used in parameter and schema names, the kinds of parent it belongs under,
// and its fields as name:type, where type is a JSON schema type, a string
// format, or an enum written a|b|c. A parent only gets children that make
// sense for what it is: an order has shipments, never variants.
var subVocab = []struct {
	name, singular string
	parents        []entity
	fields         string
}{
	{"items", "item", []entity{entityOrder}, "product_id:integer,sku:string,quantity:integer,unit_price:number"},
	{"shipments", "shipment", []entity{entityOrder}, "carrier:UPS|FedEx|USPS|DHL,tracking_number:string,status:label_created|in_transit|out_for_delivery|delivered,shipped_at:date-time"},
	{"refunds", "refund", []entity{entityOrder}, "amount:number,reason:damaged|wrong_item|not_as_described|late_delivery|changed_mind,status:pending|approved|rejected|processed,processed_by_email:string"},
	{"payments", "payment", []entity{entityOrder}, "amount:number,method:card|paypal|apple_pay|bank_transfer,status:succeeded|pending|failed|refunded,provider_ref:string"},
	{"invoices", "invoice", []entity{entityOrder, entityPerson}, "amount:number,currency:string,status:draft|open|paid|void,pdf_url:uri"},
	{"notes", "note", []entity{entityOrder, entityPerson, entityGeneric}, "author:string,body:string,is_internal:boolean"},
	{"history", "history", []entity{entityOrder, entityCatalog, entityContent, entityGeneric}, "action:created|updated|deleted|restored,actor_email:string,changes:object"},
	{"events", "event", []entity{entityOrder, entityPerson, entityGeneric}, "type:created|updated|viewed|exported|login,source:web|ios|android|api,ip_address:string"},
	{"variants", "variant", []entity{entityCatalog}, "sku:string,color:string,size:string,price:number,stock:integer"},
	{"reviews", "review", []entity{entityCatalog}, "rating:integer,title:string,comment:string,is_verified:boolean"},
	{"inventory", "inventory", []entity{entityCatalog}, "warehouse:main|east|west|returns,stock:integer,reserved_count:integer,updated_at:date-time"},
	{"images", "image", []entity{entityCatalog}, "image_url:string,alt_text:string,position:integer,is_primary:boolean"},
	{"tags", "tag", []entity{entityCatalog, entityGeneric}, "label:string,color:string"},
	{"questions", "question", []entity{entityCatalog}, "question:string,answer:string,is_answered:boolean,asked_by_email:string"},
	{"price-history", "price_change", []entity{entityCatalog}, "price:number,previous_price:number,reason:promotion|cost_update|correction,changed_by_email:string"},
	{"addresses", "address", []entity{entityPerson}, "street:string,city:string,state:string,zip:string,country:string,phone:string,is_default:boolean"},
	{"sessions", "session", []entity{entityPerson}, "ip_address:string,device:web|ios|android|api,last_seen_at:date-time,expires_at:date-time"},
	{"api-keys", "api_key", []entity{entityPerson}, "label:string,scope:read|write|admin,token_hash:string,last_used_at:date-time"},
	{"permissions", "permission", []entity{entityPerson}, "scope:read|write|admin|billing|export,granted_by_email:string,expires_at:date-time"},
	{"payment-methods", "payment_method", []entity{entityPerson}, "brand:Visa|Mastercard|American Express|Discover,last4:string,exp_month:integer,exp_year:integer,is_default:boolean"},
	{"notifications", "notification", []entity{entityPerson}, "channel:email|sms|push,type:order_shipped|order_delivered|price_drop|newsletter,read_at:date-time"},
	{"wishlist", "wishlist_item", []entity{entityPerson}, "product_id:integer,note:string,added_at:date-time"},
	{"audit", "audit_entry", []entity{entityPerson, entityGeneric}, "action:create|update|delete|login|export,actor_email:string,ip_address:string"},
	{"replies", "reply", []entity{entityContent}, "author:string,body:string,is_staff:boolean"},
	{"votes", "vote", []entity{entityContent}, "user_email:string,is_helpful:boolean"},
	{"flags", "flag", []entity{entityContent}, "reason:spam|offensive|off_topic|other,status:open|resolved|dismissed,reporter_email:string"},
	{"attachments", "attachment", []entity{entityContent, entityOrder, entityGeneric}, "label:string,content_type:application/pdf|image/png|image/jpeg|text/csv,size_bytes:integer,file_url:uri"},
}

// namespaces are the extra API prefixes the resource set is repeated under,
// in order, once the first namespace and its next version are full.
var namespaces = []string{
	"/api/internal/v1", "/api/partner/v1", "/api/mobile/v1", "/api/public/v1", "/api/staff/v1", "/api/legacy/v1",
	"/api/reporting/v1", "/api/billing/v1", "/api/internal/v2", "/api/partner/v2", "/api/mobile/v2", "/api/beta",
}

// Operations counts the operations (method and path pairs) of OpenAPI paths.
func Operations(paths map[string]any) int {
	n := 0
	for _, it := range paths {
		m, _ := it.(map[string]any)
		for k := range m {
			switch k {
			case "get", "put", "post", "delete", "options", "head", "patch", "trace":
				n++
			}
		}
	}
	return n
}

// scale returns the routes to add to base, the filtered base decoy set.
func (d *Decoys) scale(base []*route) []*route {
	if d.opt.Ratio <= 0 {
		return nil
	}
	paths, _ := d.opt.Spec["paths"].(map[string]any)
	ops := Operations(paths)
	if ops == 0 {
		// No spec: scale from a typical small API so the ratio still matters.
		ops = noSpecOperations
	}
	target := min(max(int(d.opt.Ratio*float64(ops)), minFake), maxFake)
	n := 0
	for _, rt := range base {
		if rt.doc != nil {
			n += len(rt.methods)
		}
	}
	var out []*route
	add := func(rs ...*route) {
		for _, rt := range rs {
			if n < target && !d.shadows(rt) {
				out = append(out, rt)
				n += len(rt.methods)
			}
		}
	}
	var parents []*resource
	for _, res := range d.spec.resources {
		if !reservedNames[res.name] {
			parents = append(parents, res)
		}
	}
	r := d.seed.rng("scale")
	vocab := append(subVocab[:0:0], subVocab...)
	r.Shuffle(len(vocab), func(i, j int) { vocab[i], vocab[j] = vocab[j], vocab[i] })
	var subs []*resource
	fields, writes := map[*resource]string{}, map[*resource]bool{}
	for _, v := range vocab {
		for _, p := range parents {
			if slices.Contains(v.parents, p.kind) {
				s := &resource{name: v.name, singular: v.singular, param: v.singular + "_id", size: p.size * maxChildren, parent: p}
				subs, fields[s], writes[s] = append(subs, s), v.fields, r.IntN(2) == 0
			}
		}
	}
	for i, ns := range append([]string{d.base, nextVersion(d.base)}, namespaces...) {
		if ns == "" || i > 0 && (ns == d.base || d.spec.under(ns)) || n >= target {
			continue
		}
		before := len(out)
		if i > 0 {
			for _, p := range parents {
				add(d.mirror(ns, p)...)
			}
		}
		for _, s := range subs {
			if n >= target {
				break
			}
			if s.schema == "" { // lazily, so unused schemas stay out of the served document
				s.schema = d.subSchema(s, fields[s])
				s.kind = d.spec.kindOf(s.schema, s.name)
			}
			add(d.mirror(ns, s)...)
			if writes[s] {
				add(d.write(ns, s))
			}
		}
		if i > 0 && len(out) > before {
			for _, rt := range d.discovery(ns) {
				if !d.shadows(rt) {
					out = append(out, rt)
				}
			}
			out = append(out, &route{kind: "not-found", path: ns, prefix: true, methods: anyMethods, serve: notFound, summary: "Rest of a generated decoy namespace: FastAPI-style 404s"})
		}
	}
	return out
}

// subSchema returns the item schema of a sub-resource: a real schema of the
// same name when the upstream has one (reviews -> ReviewResponse), otherwise
// one synthesized from the vocabulary fields.
func (d *Decoys) subSchema(s *resource, fields string) string {
	t := strings.ReplaceAll(titleWords(s.singular), " ", "")
	pt := strings.ReplaceAll(titleWords(s.parent.singular), " ", "")
	for _, n := range []string{pt + t, pt + t + "Response", t, t + "Response", t + "Out", t + "Public"} {
		if _, ok := d.spec.schemas[n]; ok && d.spec.hasID(n) {
			return n
		}
	}
	pid := map[string]any{"type": "integer", "title": titleWords(s.parent.singular + "_id")}
	if s.parent.uuid {
		pid = map[string]any{"type": "string", "format": "uuid", "title": pid["title"]}
	}
	props := map[string]any{"id": integer("Id"), s.parent.singular + "_id": pid, "created_at": map[string]any{"type": "string", "format": "date-time", "title": "Created At"}}
	req := []string{"id", s.parent.singular + "_id"}
	for _, f := range strings.Split(fields, ",") {
		name, typ, _ := strings.Cut(f, ":")
		sc := map[string]any{"type": typ, "title": titleWords(name)}
		switch {
		case strings.Contains(typ, "|"):
			var enum []any
			for _, e := range strings.Split(typ, "|") {
				enum = append(enum, e)
			}
			sc["type"], sc["enum"] = "string", enum
		case typ == "date-time" || typ == "uri":
			sc["type"], sc["format"] = "string", typ
		}
		props[name] = sc
		req = append(req, name)
	}
	name := d.addSchema(pt+t, obj(req, props))
	d.spec.setOrder(name, append(append([]string{"id", s.parent.singular + "_id"}, fieldNames(fields)...), "created_at"))
	return name
}

func fieldNames(fields string) []string {
	var out []string
	for _, f := range strings.Split(fields, ",") {
		name, _, _ := strings.Cut(f, ":")
		out = append(out, name)
	}
	return out
}

// window is the part of a resource's table a listing covers: all of it for a
// top-level resource, a parent's few children for a sub-resource.
type window struct {
	off, n   int
	embedded []any // the children the parent object itself embeds, when it does
}

// maxChildren bounds how many children one parent has.
const maxChildren = 9

func (w window) has(g *gen, res *resource, id any) bool {
	if res.parent == nil {
		return true
	}
	for i := 0; i < w.n; i++ {
		if idString(g.idAt(res, w.off+i)) == idString(id) {
			return true
		}
	}
	return false
}

// owner validates the parent id in a sub-resource path. It returns that id
// and the rows of the parent's own children. ok is false once an error has
// been written; routes of top-level resources always pass.
func (d *Decoys) owner(w http.ResponseWriter, res *resource, p map[string]string) (any, window, bool) {
	if res.parent == nil {
		return nil, window{n: res.size}, true
	}
	id, e, ok := d.gen.parseID(res.parent, p[res.parent.param])
	if e != nil {
		invalid(w, *e)
		return nil, window{}, false
	}
	if !ok {
		detail(w, http.StatusNotFound, humanName(res.parent.singular)+" not found")
		return nil, window{}, false
	}
	// Each parent owns its own block of the child table, so no child is
	// listed under two parents.
	// A parent that embeds these children (an order's items) lists exactly
	// those, so /orders/5/items agrees with /orders/5.
	if arr, ok := d.gen.item(res.parent, id)[res.name].([]any); ok && embeds(d.spec, res) {
		return id, window{n: len(arr), embedded: arr}, true
	}
	h := d.seed.sum("owner", res.parent.name, res.name, idString(id))
	idx := int(binary.LittleEndian.Uint32(h[:4]) % uint32(res.parent.size))
	if n, ok := id.(int64); ok {
		idx = d.gen.rowIndex(res.parent, n)
	}
	return id, window{off: idx * maxChildren, n: int(h[4]) % maxChildren}, true
}

// embeds reports whether the parent's item schema has the children as an
// array of the sub-resource's own schema.
func embeds(s *spec, res *resource) bool {
	ps, _ := s.props(res.parent.schema)[res.name].(map[string]any)
	if ps == nil {
		return false
	}
	items, _ := nonNull(ps)["items"].(map[string]any)
	return refName(items) == res.schema
}

// own points a sub-resource item at the parent from the path, when its schema
// has the field.
func own(res *resource, item map[string]any, owner any) map[string]any {
	if p := res.parent; p != nil && item[p.singular+"_id"] != nil {
		item[p.singular+"_id"] = owner
	}
	return item
}

// write is a create operation on a sub-resource. It never creates anything:
// it answers with the app's authentication, validation or conflict errors.
func (d *Decoys) write(ns string, s *resource) *route {
	p := s.parent
	body := s.schema
	if c := strings.TrimSuffix(s.schema, "Response") + "Create"; d.spec.schema(c) != nil {
		body = c
	}
	name := "create_" + p.singular + "_" + s.singular
	return &route{kind: "internal-api", path: ns + "/" + p.name + "/{" + p.param + "}/" + s.name, methods: postOnly, summary: "Create a " + p.singular + "'s " + s.singular + ": only ever answers with auth, validation or conflict errors",
		doc: &opDoc{name: name, tag: p.name, summary: titleWords(name), params: []paramDoc{d.idParam(p)}, body: ref(body), resp: ref(s.schema), secured: true},
		serve: func(w http.ResponseWriter, r *http.Request, params map[string]string) {
			if _, ok := d.admin(w, r); !ok {
				return
			}
			if _, _, ok := d.owner(w, s, params); !ok {
				return
			}
			if raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16)); !json.Valid(raw) {
				invalid(w, missing("body"))
				return
			}
			detail(w, http.StatusConflict, titleWords(s.singular)+" already exists")
		}}
}
