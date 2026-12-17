package decoy

import (
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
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

// subVocab is the sub-resource vocabulary: whether it fits user-like parents,
// other parents, and its fields as name:type, where type is a JSON schema
// type, a string format, or an enum written a|b|c.
var subVocab = []struct {
	name       string
	user, item bool
	fields     string
}{
	{"reviews", false, true, "rating:integer,title:string,comment:string,is_verified:boolean"},
	{"variants", false, true, "sku:string,color:string,size:string,price:number,stock:integer"},
	{"inventory", false, true, "warehouse:main|east|west|returns,stock:integer,reserved_count:integer,updated_at:date-time"},
	{"history", true, true, "action:created|updated|deleted|restored,actor_email:string,changes:object"},
	{"attachments", true, true, "label:string,content_type:application/pdf|image/png|image/jpeg|text/csv,size_bytes:integer,file_url:uri"},
	{"notes", true, true, "author:string,body:string,is_internal:boolean"},
	{"tags", true, true, "label:string,color:string"},
	{"events", true, true, "type:created|updated|viewed|exported|login,source:web|ios|android|api,ip_address:string"},
	{"permissions", true, false, "scope:read|write|admin|billing|export,granted_by_email:string,expires_at:date-time"},
	{"audit", true, true, "action:create|update|delete|login|export,actor_email:string,ip_address:string"},
	{"comments", false, true, "author:string,body:string"},
	{"shipments", false, true, "carrier:UPS|FedEx|USPS|DHL,tracking_number:string,status:string,shipped_at:date-time"},
	{"refunds", false, true, "amount:number,reason:string,status:string,processed_by_email:string"},
	{"invoices", true, true, "amount:number,currency:string,status:string,pdf_url:uri"},
	{"sessions", true, false, "ip_address:string,device:web|ios|android|api,last_seen_at:date-time,expires_at:date-time"},
	{"tokens", true, false, "label:string,scope:read|write|admin,token_hash:string,last_used_at:date-time"},
	{"addresses", true, false, "street:string,city:string,zip:string,country:string"},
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
			if p.userLike && v.user || !p.userLike && v.item {
				s := &resource{name: v.name, singular: singular(v.name), param: singular(v.name) + "_id", size: 500 + r.IntN(5000), parent: p}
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
	for _, n := range []string{t, t + "Response", t + "Out", t + "Public"} {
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
	return d.addSchema(strings.ReplaceAll(titleWords(s.parent.singular), " ", "")+t, obj(req, props))
}

// owner validates the parent id in a sub-resource path. It returns that id
// and the row offset the parent's children start at, so that each parent
// lists its own children. ok is false once an error has been written; routes
// of top-level resources always pass.
func (d *Decoys) owner(w http.ResponseWriter, res *resource, p map[string]string) (any, int, bool) {
	if res.parent == nil {
		return nil, 0, true
	}
	id, e, ok := d.gen.parseID(res.parent, p[res.parent.param])
	if e != nil {
		invalid(w, *e)
		return nil, 0, false
	}
	if !ok {
		detail(w, http.StatusNotFound, titleWords(res.parent.singular)+" not found")
		return nil, 0, false
	}
	h := d.seed.sum("owner", res.parent.name, res.name, idString(id))
	return id, int(binary.LittleEndian.Uint32(h[:4]) % uint32(res.size)), true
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
