// SPDX-License-Identifier: MIT

package decoy

import (
	"fmt"
	"math"
	"net/url"
	"strconv"
	"strings"
)

// paging is how a decoy list reads its window from the query string: the
// same parameters, bounds and defaults as the real list of that resource,
// or as most real lists when the resource's own takes none.
type paging struct {
	params            []paramDoc
	start, count, num string // e.g. "skip", "limit", "" (or "", "size", "page")
}

// defaultPaging is FastAPI's usual skip/limit pair.
var defaultPaging = []any{
	map[string]any{"name": "skip", "in": "query", "required": false, "schema": map[string]any{"type": "integer", "minimum": 0, "default": 0, "title": "Skip"}},
	map[string]any{"name": "limit", "in": "query", "required": false, "schema": map[string]any{"type": "integer", "maximum": 100, "minimum": 1, "default": 10, "title": "Limit"}},
}

func (s *spec) pagingFor(res *resource) paging {
	name := res.name
	if res.parent != nil {
		name = ""
	}
	ps := s.paging[name]
	if len(ps) == 0 {
		ps = s.anyPage
	}
	if len(ps) == 0 {
		ps = defaultPaging
	}
	var pg paging
	for _, p := range ps {
		pm, _ := p.(map[string]any)
		n, _ := pm["name"].(string)
		sc, _ := pm["schema"].(map[string]any)
		pg.params = append(pg.params, paramDoc{name: n, in: "query", schema: sc})
		switch n {
		case "skip", "offset":
			pg.start = n
		case "page":
			pg.num = n
		default:
			pg.count = n
		}
	}
	if pg.count == "" {
		pg.count = "limit"
		pg.params = append(pg.params, paramDoc{name: "limit", in: "query", schema: map[string]any{"type": "integer", "maximum": 100, "minimum": 1, "default": 10, "title": "Limit"}})
	}
	return pg
}

func (pg paging) schema(name string) map[string]any {
	for _, p := range pg.params {
		if p.name == name {
			return p.schema
		}
	}
	return nil
}

// parse returns the 0-based offset and the page size, or the validation
// errors FastAPI would answer with.
func (pg paging) parse(q url.Values) (int, int, []verr) {
	var errs []verr
	get := func(name string, def int) int {
		sc := pg.schema(name)
		if d, ok := num(sc["default"]); ok {
			def = int(d)
		}
		raw, ok := q[name]
		if name == "" || !ok || len(raw) == 0 {
			return def
		}
		v, err := strconv.Atoi(strings.TrimSpace(raw[0]))
		if err != nil {
			errs = append(errs, verr{Type: "int_parsing", Loc: []any{"query", name}, Msg: "Input should be a valid integer, unable to parse string as an integer", Input: raw[0]})
			return def
		}
		if lo, ok := num(sc["minimum"]); ok && v < int(lo) {
			errs = append(errs, verr{Type: "greater_than_equal", Loc: []any{"query", name}, Msg: fmt.Sprintf("Input should be greater than or equal to %d", int(lo)), Input: raw[0], Ctx: map[string]any{"ge": int(lo)}})
		}
		if hi, ok := num(sc["maximum"]); ok && v > int(hi) {
			errs = append(errs, verr{Type: "less_than_equal", Loc: []any{"query", name}, Msg: fmt.Sprintf("Input should be less than or equal to %d", int(hi)), Input: raw[0], Ctx: map[string]any{"le": int(hi)}})
		}
		return v
	}
	limit := get(pg.count, 10)
	start := 0
	switch {
	case pg.start != "":
		start = get(pg.start, 0)
	case pg.num != "":
		start = (get(pg.num, 1) - 1) * max(limit, 0)
	}
	// Unbounded parameters: what PostgreSQL would make of them.
	start, limit = max(start, 0), min(max(limit, 0), 1000)
	return start, limit, errs
}

// envelopeBody wraps a page of items the way the real lists do.
func (d *Decoys) envelopeBody(r *url.URL, pg paging, items []any, start, limit, total int) map[string]any {
	e := d.spec.envelope
	out := map[string]any{}
	props := d.spec.props(e.schema)
	next := func(off int) any {
		if off < 0 || off >= total || limit == 0 {
			return nil
		}
		q := r.Query()
		if pg.start != "" {
			q.Set(pg.start, strconv.Itoa(off))
		} else if pg.num != "" {
			q.Set(pg.num, strconv.Itoa(off/limit+1))
		}
		q.Set(pg.count, strconv.Itoa(limit))
		return r.Path + "?" + q.Encode()
	}
	for k := range props {
		switch n := strings.ToLower(k); {
		case k == e.field:
			out[k] = items
		case n == "total" || n == "count" || n == "total_count" || n == "total_items":
			out[k] = total
		case n == "page":
			if limit > 0 {
				out[k] = start/limit + 1
			} else {
				out[k] = 1
			}
		case n == "pages" || n == "total_pages":
			out[k] = int(math.Ceil(float64(total) / float64(max(limit, 1))))
		case n == "size" || n == "limit" || n == "per_page" || n == "page_size":
			out[k] = limit
		case n == "skip" || n == "offset":
			out[k] = start
		case n == "has_more" || n == "has_next":
			out[k] = start+limit < total
		case n == "has_previous" || n == "has_prev":
			out[k] = start > 0
		case n == "next" || n == "next_url" || n == "next_page":
			out[k] = next(start + limit)
		case n == "previous" || n == "prev" || n == "previous_url":
			out[k] = nil
			if start > 0 {
				out[k] = next(max(start-limit, 0))
			}
		}
	}
	return out
}
