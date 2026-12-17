package decoy

import (
	"maps"
	"strings"
)

// A view projects the same underlying row for both list and detail requests.
// Keep the original resource pointer because the generator uses it to identify
// the search resource. The projection also applies to OpenAPI properties.
type namespaceView struct {
	res               *resource
	ns, field, schema string
}

func (d *Decoys) view(res *resource, ns string) namespaceView {
	v := namespaceView{res: res, ns: ns, schema: d.itemSchema(res)}
	if ns == d.base {
		return v
	}
	switch {
	case strings.Contains(ns, "/mobile/"):
		v.field = "sync_tag"
	case strings.Contains(ns, "/internal/"):
		v.field = "cost_center"
	case strings.Contains(ns, "/legacy/"):
		v.field = "record_no"
	case strings.Contains(ns, "/partner/"):
		v.field = "external_ref"
	case strings.Contains(ns, "/public/"):
		v.field = "public_id"
	case strings.Contains(ns, "/staff/"):
		v.field = "assigned_team"
	case strings.Contains(ns, "/reporting/"):
		v.field = "snapshot_id"
	case strings.Contains(ns, "/billing/"):
		v.field = "ledger_ref"
	default:
		v.field = "revision"
	}
	props := maps.Clone(d.spec.props(v.schema))
	v.project(props)
	props[v.field] = str(titleWords(v.field))
	required := []string{v.field}
	original, _ := d.spec.schema(v.schema)["required"].([]any)
	for _, key := range original {
		if name, ok := key.(string); ok && props[name] != nil && name != v.field {
			required = append(required, name)
		}
	}
	v.schema = d.addSchema(v.schema+"_"+v.field, obj(required, props))
	return v
}

func (v namespaceView) project(row map[string]any) {
	switch v.field {
	case "sync_tag", "public_id":
		for key := range row {
			switch key {
			case "id", "name", "title", "username", "price", "status", "image_url", "created_at", "amount", "currency":
				continue
			}
			if !strings.HasSuffix(key, "_id") {
				delete(row, key)
			}
		}
	case "record_no":
		for from, to := range map[string]string{"created_at": "created", "updated_at": "modified", "image_url": "image"} {
			if val, ok := row[from]; ok {
				row[to] = val
				delete(row, from)
			}
		}
	}
}

func (v namespaceView) item(d *Decoys, id, owner any) map[string]any {
	row := own(v.res, d.gen.item(v.res, id), owner)
	if v.field == "" {
		return row
	}
	v.project(row)
	ref := d.seed.hex(12, "view", v.ns, v.res.name, idString(owner), idString(id))
	switch v.field {
	case "cost_center":
		ref = "CC-" + strings.ToUpper(ref[:4])
	case "record_no":
		ref = idString(id)
	case "assigned_team":
		ref = "ops-" + ref[:2]
	}
	row[v.field] = ref
	return row
}
