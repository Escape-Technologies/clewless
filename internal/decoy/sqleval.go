// SPDX-License-Identifier: MIT

package decoy

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"fmt"
	"math"
	"math/rand/v2"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	rowBudget  = 40000            // rows examined per statement before the fake statement_timeout
	maxSleep   = 10 * time.Second // cap on pg_sleep and timeouts, like statement_timeout
	maxOutRows = 5000
	maxText    = 1 << 20
)

type exec struct {
	db      *database
	budget  int
	sleep   time.Duration
	memo    map[*query]*result
	hitLvl  int // shallowest scope level a column lookup resolved at
	rnd     *rand.Rand
	stack   int
	inWhere bool
}

type result struct {
	cols  []string
	types []string
	rows  [][]val
}

type relCol struct{ table, name, typ string }

type scope struct {
	cols   []relCol
	row    []val
	group  [][]val // rows of the current group when aggregating
	parent *scope
	level  int
}

// run executes a possibly stacked query and returns the first statement's
// rows. pg_sleep and timeouts are honoured here, bounded and cancellable.
func (db *database) run(ctx context.Context, sql string) (*result, *sqlErr) {
	stmts, err := parseSQL(sql)
	var first *result
	var e *exec
	if err == nil {
		e = &exec{db: db, budget: rowBudget, memo: map[*query]*result{}, hitLvl: math.MaxInt, rnd: db.d.seed.rng("random", sql)}
		for _, st := range stmts {
			if st.verb != "" {
				switch st.verb {
				case "set", "begin", "commit", "rollback", "show", "explain":
					continue
				case "copy":
					err = &sqlErr{class: "InsufficientPrivilege", msg: "must be superuser or have privileges of the pg_execute_server_program role to COPY to or from an external program", pos: st.pos,
						hint: "Anyone can COPY to stdout or from stdin. psql's \\copy command also works for anyone."}
				default:
					err = &sqlErr{class: "ReadOnlySqlTransaction", msg: fmt.Sprintf("cannot execute %s in a read-only transaction", strings.ToUpper(st.verb)), pos: -1}
				}
				break
			}
			var r *result
			r, err = e.query(st.q, nil, 0)
			if err != nil {
				break
			}
			if first == nil {
				first = r
			}
		}
		sleep(ctx, e.sleep)
	}
	if err == nil && first == nil {
		first = &result{}
	}
	return first, err
}

func (e *exec) addSleep(sec float64) {
	if math.IsNaN(sec) || sec <= 0 {
		return
	}
	d := maxSleep
	if sec < maxSleep.Seconds() {
		d = time.Duration(sec * float64(time.Second))
	}
	e.sleep = min(e.sleep+d, maxSleep)
}

func (e *exec) tick(n int) *sqlErr {
	e.budget -= n
	if e.budget < 0 {
		e.sleep = maxSleep
		return &sqlErr{class: "QueryCanceled", msg: "canceling statement due to statement timeout", pos: -1}
	}
	return nil
}

func (e *exec) query(q *query, parent *scope, level int) (*result, *sqlErr) {
	e.stack++
	defer func() { e.stack-- }()
	if e.stack > 64 {
		return nil, &sqlErr{class: "StatementTooComplex", msg: "stack depth limit exceeded", pos: -1, hint: `Increase the configuration parameter "max_stack_depth" (currently 2048kB), after ensuring the platform's stack depth limit is adequate.`}
	}
	limit, offset := int64(-1), int64(0)
	if q.limit != nil {
		v, err := e.intArg(q.limit, "LIMIT")
		if err != nil {
			return nil, err
		}
		limit = v
	}
	if q.offset != nil {
		v, err := e.intArg(q.offset, "OFFSET")
		if err != nil {
			return nil, err
		}
		offset = v
	}
	need := int64(-1)
	single := len(q.selects) == 1
	if single && limit >= 0 {
		need = limit + offset
	}
	var out *result
	for i, s := range q.selects {
		var ob []orderItem
		if single {
			ob = q.orderBy
		}
		r, err := e.selectRows(s, parent, level, need, ob)
		if err != nil {
			return nil, err
		}
		if i == 0 {
			out = r
			continue
		}
		if len(r.cols) != len(out.cols) {
			return nil, &sqlErr{class: "SyntaxError", msg: "each UNION query must have the same number of columns", pos: s.pos}
		}
		for j := range out.types {
			t, ok := unionType(out.types[j], r.types[j])
			if !ok {
				return nil, &sqlErr{class: "DatatypeMismatch", msg: fmt.Sprintf("UNION types %s and %s cannot be matched", out.types[j], r.types[j]), pos: s.pos}
			}
			out.types[j] = t
		}
		out.rows = append(out.rows, r.rows...)
	}
	for _, row := range out.rows {
		for j, v := range row {
			if v.unknownLit() && category(out.types[j]) != "S" {
				cv, err := castVal(v, out.types[j], -1)
				if err != nil {
					return nil, err
				}
				row[j] = cv
			}
		}
	}
	if !single && len(q.orderBy) > 0 {
		var keys []int
		var descs []bool
		for _, o := range q.orderBy {
			idx := -1
			switch x := o.e.(type) {
			case *litNode:
				if x.v.k == vInt {
					if x.v.i < 1 || int(x.v.i) > len(out.cols) {
						return nil, &sqlErr{class: "InvalidColumnReference", msg: fmt.Sprintf("ORDER BY position %d is not in select list", x.v.i), pos: -1}
					}
					idx = int(x.v.i) - 1
				}
			case *colNode:
				for j, c := range out.cols {
					if c == x.name {
						idx = j
					}
				}
			}
			if idx < 0 {
				return nil, &sqlErr{class: "FeatureNotSupported", msg: "invalid UNION/INTERSECT/EXCEPT ORDER BY clause", pos: -1, hint: "Only result column names can be used, not expressions or functions."}
			}
			keys, descs = append(keys, idx), append(descs, o.desc)
		}
		sort.SliceStable(out.rows, func(a, b int) bool {
			for k, idx := range keys {
				c := cmpSort(out.rows[a][idx], out.rows[b][idx])
				if c != 0 {
					return (c < 0) != descs[k]
				}
			}
			return false
		})
	}
	if offset > 0 {
		if offset >= int64(len(out.rows)) {
			out.rows = nil
		} else {
			out.rows = out.rows[offset:]
		}
	}
	if limit >= 0 && limit < int64(len(out.rows)) {
		out.rows = out.rows[:limit]
	}
	return out, nil
}

func (e *exec) intArg(n node, what string) (int64, *sqlErr) {
	v, err := e.eval(n, nil)
	if err != nil {
		return 0, err
	}
	if v.null() {
		return -1, nil
	}
	if !v.numeric() {
		cv, err := castVal(v, "bigint", -1)
		if err != nil {
			return 0, err
		}
		v = cv
	}
	if v.float() < 0 {
		return 0, &sqlErr{class: "InvalidRowCountInLimitClause", msg: what + " must not be negative", pos: -1}
	}
	return int64(v.float()), nil
}

type source struct {
	cols []relCol
	size int
	row  func(int) []val
}

func (e *exec) source(f fromItem, parent *scope, level int) (*source, *sqlErr) {
	alias := f.alias
	switch {
	case f.sub != nil:
		r, err := e.query(f.sub, parent, level+1)
		if err != nil {
			return nil, err
		}
		cols := make([]relCol, len(r.cols))
		for i, c := range r.cols {
			cols[i] = relCol{table: alias, name: c, typ: r.types[i]}
		}
		return &source{cols: cols, size: len(r.rows), row: func(i int) []val { return r.rows[i] }}, nil
	case f.fn != nil:
		if alias == "" {
			alias = f.fn.name
		}
		switch f.fn.name {
		case "pg_sleep":
			if _, err := e.call(f.fn, parent); err != nil {
				return nil, err
			}
			return &source{cols: []relCol{{table: alias, name: alias, typ: "void"}}, size: 1, row: func(int) []val { return []val{{k: vVoid, typ: "void"}} }}, nil
		case "generate_series":
			if len(f.fn.args) < 2 {
				break
			}
			a, err := e.eval(f.fn.args[0], parent)
			if err != nil {
				return nil, err
			}
			b, err := e.eval(f.fn.args[1], parent)
			if err != nil {
				return nil, err
			}
			lo, hi := int64(a.float()), int64(b.float())
			n := hi - lo + 1
			if n < 0 {
				n = 0
			}
			if n > rowBudget {
				n = rowBudget + 1
			}
			return &source{cols: []relCol{{table: alias, name: alias, typ: "integer"}}, size: int(n), row: func(i int) []val { return []val{vInt64(lo + int64(i))} }}, nil
		}
		return nil, e.noFunc(f.fn, parent)
	}
	t := e.db.lookup(f.schema, f.name)
	if t == nil {
		name := f.name
		if f.schema != "" {
			name = f.schema + "." + f.name
		}
		return nil, &sqlErr{class: "UndefinedTable", msg: fmt.Sprintf("relation %q does not exist", name), pos: f.pos}
	}
	if t.denied {
		return nil, &sqlErr{class: "InsufficientPrivilege", msg: "permission denied for view " + t.name, pos: -1}
	}
	if alias == "" {
		alias = t.name
	}
	cols := make([]relCol, len(t.cols))
	for i, c := range t.cols {
		cols[i] = relCol{table: alias, name: c.name, typ: c.typ}
	}
	return &source{cols: cols, size: t.size, row: t.row}, nil
}

func (e *exec) selectRows(s *selectStmt, parent *scope, level int, need int64, orderBy []orderItem) (*result, *sqlErr) {
	var srcs []*source
	var ons []node
	var cols []relCol
	for _, f := range s.from {
		src, err := e.source(f, parent, level)
		if err != nil {
			return nil, err
		}
		srcs = append(srcs, src)
		ons = append(ons, f.on)
		cols = append(cols, src.cols...)
	}
	agg := s.groupBy != nil || s.having != nil
	for _, it := range s.items {
		if !it.star && hasAgg(it.e) {
			agg = true
		}
	}
	if agg && s.where == nil && s.groupBy == nil && s.having == nil && len(srcs) == 1 && onlyCountStar(s.items) {
		row := make([]val, len(s.items))
		for i := range row {
			row[i] = vBig(int64(srcs[0].size))
		}
		return &result{cols: e.names(s.items, cols), types: repeat("bigint", len(row)), rows: [][]val{row}}, nil
	}
	early := need >= 0 && !agg && len(orderBy) == 0 && !s.distinct

	var matched [][]val
	visit := func(row []val) (bool, *sqlErr) {
		if s.where != nil {
			e.inWhere = true
			v, err := e.eval(s.where, &scope{cols: cols, row: row, parent: parent, level: level})
			e.inWhere = false
			if err != nil {
				return false, err
			}
			if !v.null() && v.k != vBool {
				return false, &sqlErr{class: "DatatypeMismatch", msg: "argument of WHERE must be type boolean, not type " + v.typ, pos: -1}
			}
			if v.null() || !v.b {
				return false, nil
			}
		}
		matched = append(matched, append([]val(nil), row...))
		return early && int64(len(matched)) >= need, nil
	}
	if len(srcs) == 0 {
		if _, err := visit(nil); err != nil {
			return nil, err
		}
	} else if err := e.scan(srcs, ons, cols, parent, level, 0, nil, visit); err != nil {
		return nil, err
	}

	type outRow struct {
		sc  *scope
		row []val
	}
	var outs []outRow
	if agg {
		groups := [][][]val{}
		if len(s.groupBy) == 0 {
			groups = append(groups, matched)
		} else {
			idx := map[string]int{}
			for _, row := range matched {
				sc := &scope{cols: cols, row: row, parent: parent, level: level}
				var kb strings.Builder
				for _, g := range s.groupBy {
					v, err := e.eval(g, sc)
					if err != nil {
						return nil, err
					}
					kb.WriteString(v.key())
				}
				k := kb.String()
				if i, ok := idx[k]; ok {
					groups[i] = append(groups[i], row)
				} else {
					idx[k] = len(groups)
					groups = append(groups, [][]val{row})
				}
			}
		}
		for _, g := range groups {
			first := make([]val, len(cols))
			for i := range first {
				first[i] = vNullOf(cols[i].typ)
			}
			if len(g) > 0 {
				first = g[0]
			}
			sc := &scope{cols: cols, row: first, group: g, parent: parent, level: level}
			if s.having != nil {
				v, err := e.eval(s.having, sc)
				if err != nil {
					return nil, err
				}
				if v.null() || v.k != vBool || !v.b {
					continue
				}
			}
			row, err := e.project(s.items, sc)
			if err != nil {
				return nil, err
			}
			outs = append(outs, outRow{sc, row})
		}
	} else {
		for _, m := range matched {
			sc := &scope{cols: cols, row: m, parent: parent, level: level}
			row, err := e.project(s.items, sc)
			if err != nil {
				return nil, err
			}
			outs = append(outs, outRow{sc, row})
			if len(outs) > maxOutRows {
				break
			}
		}
	}
	names := e.names(s.items, cols)
	if len(orderBy) > 0 {
		keys := make([][]val, len(outs))
		for i, o := range outs {
			for _, ob := range orderBy {
				var v val
				switch x := ob.e.(type) {
				case *litNode:
					if x.v.k == vInt {
						if x.v.i < 1 || int(x.v.i) > len(o.row) {
							return nil, &sqlErr{class: "InvalidColumnReference", msg: fmt.Sprintf("ORDER BY position %d is not in select list", x.v.i), pos: -1}
						}
						v = o.row[x.v.i-1]
						break
					}
					v = x.v
				default:
					found := false
					if c, ok := ob.e.(*colNode); ok && c.table == "" {
						for j, n := range names {
							if n == c.name {
								v, found = o.row[j], true
								break
							}
						}
					}
					if !found {
						var err *sqlErr
						v, err = e.eval(ob.e, o.sc)
						if err != nil {
							return nil, err
						}
					}
				}
				keys[i] = append(keys[i], v)
			}
		}
		perm := make([]int, len(outs))
		for i := range perm {
			perm[i] = i
		}
		sort.SliceStable(perm, func(a, b int) bool {
			for k, ob := range orderBy {
				c := cmpSort(keys[perm[a]][k], keys[perm[b]][k])
				if c != 0 {
					return (c < 0) != ob.desc
				}
			}
			return false
		})
		sorted := make([]outRow, len(outs))
		for i, p := range perm {
			sorted[i] = outs[p]
		}
		outs = sorted
	}
	res := &result{cols: names, types: e.types(s.items, cols, parent, level)}
	seen := map[string]bool{}
	for _, o := range outs {
		if s.distinct {
			var kb strings.Builder
			for _, v := range o.row {
				kb.WriteString(v.key())
			}
			if seen[kb.String()] {
				continue
			}
			seen[kb.String()] = true
		}
		res.rows = append(res.rows, o.row)
	}
	return res, nil
}

func (e *exec) scan(srcs []*source, ons []node, cols []relCol, parent *scope, level, k int, acc []val, visit func([]val) (bool, *sqlErr)) *sqlErr {
	_, err := e.scanRec(srcs, ons, cols, parent, level, k, acc, visit)
	return err
}

func (e *exec) scanRec(srcs []*source, ons []node, cols []relCol, parent *scope, level, k int, acc []val, visit func([]val) (bool, *sqlErr)) (bool, *sqlErr) {
	if k == len(srcs) {
		return visit(acc)
	}
	width := len(acc) + len(srcs[k].cols)
	for i := 0; i < srcs[k].size; i++ {
		if err := e.tick(1); err != nil {
			return true, err
		}
		row := make([]val, 0, width)
		row = append(append(row, acc...), srcs[k].row(i)...)
		if ons[k] != nil {
			v, err := e.eval(ons[k], &scope{cols: cols[:width], row: row, parent: parent, level: level})
			if err != nil {
				return true, err
			}
			if v.null() || v.k != vBool || !v.b {
				continue
			}
		}
		stop, err := e.scanRec(srcs, ons, cols, parent, level, k+1, row, visit)
		if stop || err != nil {
			return true, err
		}
	}
	return false, nil
}

func (e *exec) project(items []selItem, sc *scope) ([]val, *sqlErr) {
	var out []val
	for _, it := range items {
		if it.star {
			n := 0
			for i, c := range sc.cols {
				if it.table == "" || c.table == it.table {
					out = append(out, sc.row[i])
					n++
				}
			}
			if it.table != "" && n == 0 {
				return nil, &sqlErr{class: "UndefinedTable", msg: fmt.Sprintf("missing FROM-clause entry for table %q", it.table), pos: -1}
			}
			if it.table == "" && len(sc.cols) == 0 {
				return nil, &sqlErr{class: "SyntaxError", msg: "SELECT * with no tables specified is not valid", pos: -1}
			}
			continue
		}
		v, err := e.eval(it.e, sc)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

func (e *exec) names(items []selItem, cols []relCol) []string {
	var out []string
	for _, it := range items {
		switch {
		case it.star:
			for _, c := range cols {
				if it.table == "" || c.table == it.table {
					out = append(out, c.name)
				}
			}
		case it.alias != "":
			out = append(out, it.alias)
		default:
			out = append(out, exprName(it.e))
		}
	}
	return out
}

func exprName(n node) string {
	switch x := n.(type) {
	case *colNode:
		return x.name
	case *funcNode:
		return x.name
	case *castNode:
		if _, ok := x.x.(*litNode); ok {
			return normType(x.typ)
		}
		return exprName(x.x)
	case *caseNode:
		return "case"
	case *existsNode:
		return "exists"
	}
	return "?column?"
}

func (e *exec) types(items []selItem, cols []relCol, parent *scope, level int) []string {
	sc := &scope{cols: cols, parent: parent, level: level}
	var out []string
	for _, it := range items {
		if it.star {
			for _, c := range cols {
				if it.table == "" || c.table == it.table {
					out = append(out, c.typ)
				}
			}
			continue
		}
		out = append(out, e.typeOf(it.e, sc))
	}
	return out
}

func repeat(s string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = s
	}
	return out
}

var aggs = map[string]bool{"count": true, "sum": true, "avg": true, "min": true, "max": true, "string_agg": true, "array_agg": true, "bool_and": true, "bool_or": true, "json_agg": true, "every": true}

func hasAgg(n node) bool {
	switch x := n.(type) {
	case *funcNode:
		if aggs[x.name] {
			return true
		}
		for _, a := range x.args {
			if hasAgg(a) {
				return true
			}
		}
	case *binNode:
		return hasAgg(x.l) || hasAgg(x.r)
	case *unaryNode:
		return hasAgg(x.x)
	case *castNode:
		return hasAgg(x.x)
	case *caseNode:
		for _, w := range x.whens {
			if hasAgg(w[0]) || hasAgg(w[1]) {
				return true
			}
		}
		return x.els != nil && hasAgg(x.els)
	}
	return false
}

func onlyCountStar(items []selItem) bool {
	for _, it := range items {
		f, ok := it.e.(*funcNode)
		if it.star || !ok || f.name != "count" || !f.star {
			return false
		}
	}
	return true
}

func (v val) key() string {
	if v.null() {
		return "\x00N\x01"
	}
	return v.text() + "\x01"
}

func cmpSort(a, b val) int {
	switch {
	case a.null() && b.null():
		return 0
	case a.null():
		return 1
	case b.null():
		return -1
	case a.numeric() && b.numeric():
		return cmpF(a.float(), b.float())
	case a.k == vBool && b.k == vBool:
		return cmpF(b2f(a.b), b2f(b.b))
	}
	return strings.Compare(a.text(), b.text())
}

func cmpF(a, b float64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

func b2f(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

// Evaluation

func (e *exec) eval(n node, sc *scope) (val, *sqlErr) {
	switch x := n.(type) {
	case *litNode:
		return x.v, nil
	case *colNode:
		return e.col(x, sc)
	case *unaryNode:
		v, err := e.eval(x.x, sc)
		if err != nil {
			return null, err
		}
		if x.op == "not" {
			if v.null() {
				return vNullOf("boolean"), nil
			}
			b, err := boolOf(v, "NOT")
			return vBoolean(!b), err
		}
		switch {
		case v.null():
			return v, nil
		case v.k == vInt:
			return val{k: vInt, i: -v.i, typ: v.typ}, nil
		case v.k == vNum:
			return val{k: vNum, f: -v.f, typ: v.typ}, nil
		case v.unknownLit():
			cv, err := castVal(v, "integer", -1)
			if err != nil {
				return null, err
			}
			return vInt64(-cv.i), nil
		}
		return null, noOp("-", "", v.typ, -1)
	case *binNode:
		return e.binary(x, sc)
	case *funcNode:
		return e.call(x, sc)
	case *castNode:
		v, err := e.eval(x.x, sc)
		if err != nil {
			return null, err
		}
		return castVal(v, x.typ, x.pos)
	case *caseNode:
		var operand val
		if x.operand != nil {
			v, err := e.eval(x.operand, sc)
			if err != nil {
				return null, err
			}
			operand = v
		}
		for _, w := range x.whens {
			c, err := e.eval(w[0], sc)
			if err != nil {
				return null, err
			}
			if x.operand != nil {
				c, err = compare("=", operand, c, -1)
				if err != nil {
					return null, err
				}
			}
			if !c.null() && c.k != vBool {
				return null, &sqlErr{class: "DatatypeMismatch", msg: "argument of CASE/WHEN must be type boolean, not type " + c.typ, pos: -1}
			}
			if !c.null() && c.b {
				return e.eval(w[1], sc)
			}
		}
		if x.els != nil {
			return e.eval(x.els, sc)
		}
		return null, nil
	case *subNode:
		r, err := e.sub(x.q, sc)
		if err != nil {
			return null, err
		}
		if len(r.cols) != 1 {
			return null, &sqlErr{class: "SyntaxError", msg: "subquery must return only one column", pos: -1}
		}
		switch len(r.rows) {
		case 0:
			return vNullOf(r.types[0]), nil
		case 1:
			return r.rows[0][0], nil
		}
		return null, &sqlErr{class: "CardinalityViolation", msg: "more than one row returned by a subquery used as an expression", pos: -1}
	case *existsNode:
		r, err := e.sub(x.q, sc)
		if err != nil {
			return null, err
		}
		return vBoolean(len(r.rows) > 0), nil
	case *inNode:
		v, err := e.eval(x.x, sc)
		if err != nil {
			return null, err
		}
		var cands []val
		if x.q != nil {
			r, err := e.sub(x.q, sc)
			if err != nil {
				return null, err
			}
			if len(r.cols) != 1 {
				return null, &sqlErr{class: "SyntaxError", msg: "subquery has too many columns", pos: x.pos}
			}
			for _, row := range r.rows {
				cands = append(cands, row[0])
			}
		} else {
			for _, it := range x.list {
				c, err := e.eval(it, sc)
				if err != nil {
					return null, err
				}
				cands = append(cands, c)
			}
		}
		sawNull := v.null()
		for _, c := range cands {
			r, err := compare("=", v, c, x.pos)
			if err != nil {
				return null, err
			}
			if r.null() {
				sawNull = true
			} else if r.b {
				return vBoolean(!x.not), nil
			}
		}
		if sawNull {
			return vNullOf("boolean"), nil
		}
		return vBoolean(x.not), nil
	case *isNode:
		v, err := e.eval(x.x, sc)
		if err != nil {
			return null, err
		}
		var r bool
		switch x.what {
		case "null":
			r = v.null()
		default:
			if !v.null() && v.k != vBool {
				b, err := boolOf(v, "IS "+strings.ToUpper(x.what))
				if err != nil {
					return null, err
				}
				v = vBoolean(b)
			}
			r = !v.null() && v.b == (x.what == "true")
		}
		return vBoolean(r != x.not), nil
	case *betweenNode:
		v, err := e.eval(x.x, sc)
		if err != nil {
			return null, err
		}
		lo, err := e.eval(x.lo, sc)
		if err != nil {
			return null, err
		}
		hi, err := e.eval(x.hi, sc)
		if err != nil {
			return null, err
		}
		a, err := compare(">=", v, lo, x.pos)
		if err != nil {
			return null, err
		}
		b, err := compare("<=", v, hi, x.pos)
		if err != nil {
			return null, err
		}
		r := and3(a, b)
		if x.not && !r.null() {
			r.b = !r.b
		}
		return r, nil
	case *likeNode:
		v, err := e.eval(x.x, sc)
		if err != nil {
			return null, err
		}
		p, err := e.eval(x.pat, sc)
		if err != nil {
			return null, err
		}
		if v.null() || p.null() {
			return vNullOf("boolean"), nil
		}
		op := "~~"
		if x.ci {
			op = "~~*"
		}
		if !isText(v.typ) || !isText(p.typ) {
			return null, noOp(op, v.typ, p.typ, x.pos)
		}
		return vBoolean(like(v.s, p.s, x.ci) != x.not), nil
	}
	return null, &sqlErr{class: "FeatureNotSupported", msg: "unsupported expression", pos: -1}
}

func (e *exec) sub(q *query, sc *scope) (*result, *sqlErr) {
	if r, ok := e.memo[q]; ok {
		return r, nil
	}
	lvl := 0
	if sc != nil {
		lvl = sc.level + 1
	}
	saved := e.hitLvl
	e.hitLvl = math.MaxInt
	wasWhere := e.inWhere
	e.inWhere = false
	r, err := e.query(q, sc, lvl)
	e.inWhere = wasWhere
	if err == nil && e.hitLvl >= lvl {
		e.memo[q] = r // uncorrelated: evaluate once, like an InitPlan
	}
	e.hitLvl = min(saved, e.hitLvl)
	return r, err
}

func (e *exec) col(c *colNode, sc *scope) (val, *sqlErr) {
	tableSeen := false
	for s := sc; s != nil; s = s.parent {
		idx := -1
		for i, rc := range s.cols {
			if c.table != "" {
				if rc.table != c.table {
					continue
				}
				tableSeen = true
			}
			if rc.name == c.name {
				if idx >= 0 {
					return null, &sqlErr{class: "AmbiguousColumn", msg: fmt.Sprintf("column reference %q is ambiguous", c.name), pos: c.pos}
				}
				idx = i
			}
		}
		if idx >= 0 {
			e.hitLvl = min(e.hitLvl, s.level)
			if s.row == nil {
				return vNullOf(s.cols[idx].typ), nil
			}
			return s.row[idx], nil
		}
	}
	if c.table != "" {
		if !tableSeen {
			return null, &sqlErr{class: "UndefinedTable", msg: fmt.Sprintf("missing FROM-clause entry for table %q", c.table), pos: c.pos}
		}
		return null, &sqlErr{class: "UndefinedColumn", msg: fmt.Sprintf("column %s.%s does not exist", c.table, c.name), pos: c.pos}
	}
	return null, &sqlErr{class: "UndefinedColumn", msg: fmt.Sprintf("column %q does not exist", c.name), pos: c.pos}
}

func boolOf(v val, ctx string) (bool, *sqlErr) {
	switch {
	case v.k == vBool:
		return v.b, nil
	case v.unknownLit():
		cv, err := castVal(v, "boolean", -1)
		return cv.b, err
	}
	return false, &sqlErr{class: "DatatypeMismatch", msg: fmt.Sprintf("argument of %s must be type boolean, not type %s", ctx, v.typ), pos: -1}
}

func and3(a, b val) val {
	switch {
	case !a.null() && !a.b, !b.null() && !b.b:
		return vBoolean(false)
	case a.null() || b.null():
		return vNullOf("boolean")
	}
	return vBoolean(true)
}

func (e *exec) binary(x *binNode, sc *scope) (val, *sqlErr) {
	l, err := e.eval(x.l, sc)
	if err != nil {
		return null, err
	}
	if x.op == "and" || x.op == "or" {
		ctx := strings.ToUpper(x.op)
		var lb bool
		if !l.null() {
			if lb, err = boolOf(l, ctx); err != nil {
				return null, err
			}
			if x.op == "and" && !lb {
				return vBoolean(false), nil
			}
			if x.op == "or" && lb {
				return vBoolean(true), nil
			}
		}
		r, err := e.eval(x.r, sc)
		if err != nil {
			return null, err
		}
		var rb bool
		if !r.null() {
			if rb, err = boolOf(r, ctx); err != nil {
				return null, err
			}
		}
		lv, rv := vBoolean(lb), vBoolean(rb)
		if l.null() {
			lv = vNullOf("boolean")
		}
		if r.null() {
			rv = vNullOf("boolean")
		}
		if x.op == "and" {
			return and3(lv, rv), nil
		}
		switch {
		case !lv.null() && lv.b, !rv.null() && rv.b:
			return vBoolean(true), nil
		case lv.null() || rv.null():
			return vNullOf("boolean"), nil
		}
		return vBoolean(false), nil
	}
	r, err := e.eval(x.r, sc)
	if err != nil {
		return null, err
	}
	switch x.op {
	case "=", "<>", "<", ">", "<=", ">=":
		return compare(x.op, l, r, x.pos)
	case "||":
		if l.null() || r.null() {
			return vNullOf("text"), nil
		}
		if !isText(l.typ) && !isText(r.typ) && l.k != vVoid && r.k != vVoid {
			return null, noOp("||", l.typ, r.typ, x.pos)
		}
		s := l.text() + r.text()
		if len(s) > maxText {
			return null, &sqlErr{class: "ProgramLimitExceeded", msg: "out of memory", pos: -1}
		}
		return vTxt(s), nil
	}
	return arith(x.op, l, r, x.pos)
}

func isText(t string) bool {
	switch t {
	case "text", "character varying", "name", "unknown", "character", "bpchar", "json", "jsonb", "inet":
		return true
	}
	return false
}

func category(t string) string {
	switch t {
	case "smallint", "integer", "bigint", "numeric", "double precision", "real", "oid":
		return "N"
	case "boolean":
		return "B"
	case "uuid":
		return "U"
	case "timestamp without time zone", "timestamp with time zone", "date":
		return "D"
	case "void":
		return "V"
	}
	if isText(t) {
		return "S"
	}
	return t
}

func noOp(op, l, r string, pos int) *sqlErr {
	msg := fmt.Sprintf("operator does not exist: %s %s %s", l, op, r)
	if l == "" {
		msg = fmt.Sprintf("operator does not exist: %s %s", op, r)
	}
	return &sqlErr{class: "UndefinedFunction", msg: msg, pos: pos, hint: "No operator matches the given name and argument types. You might need to add explicit type casts."}
}

// unify applies PostgreSQL's rule that a bare literal takes the other side's type.
func unify(l, r val, op string, pos int) (val, val, *sqlErr) {
	lc, rc := category(l.typ), category(r.typ)
	switch {
	case l.unknownLit() && r.unknownLit():
		return l, r, nil
	case l.unknownLit():
		cv, err := castVal(l, r.typ, pos)
		return cv, r, err
	case r.unknownLit():
		cv, err := castVal(r, l.typ, pos)
		return l, cv, err
	case lc == rc:
		return l, r, nil
	}
	return l, r, noOp(op, l.typ, r.typ, pos)
}

func compare(op string, l, r val, pos int) (val, *sqlErr) {
	if l.null() || r.null() {
		return vNullOf("boolean"), nil
	}
	if l.k == vVoid || r.k == vVoid {
		return null, noOp(op, l.typ, r.typ, pos)
	}
	l, r, err := unify(l, r, op, pos)
	if err != nil {
		return null, err
	}
	var c int
	switch {
	case l.numeric() && r.numeric():
		c = cmpF(l.float(), r.float())
	case l.k == vBool && r.k == vBool:
		c = cmpF(b2f(l.b), b2f(r.b))
	default:
		c = strings.Compare(l.text(), r.text())
	}
	var b bool
	switch op {
	case "=":
		b = c == 0
	case "<>":
		b = c != 0
	case "<":
		b = c < 0
	case ">":
		b = c > 0
	case "<=":
		b = c <= 0
	case ">=":
		b = c >= 0
	}
	return vBoolean(b), nil
}

func arith(op string, l, r val, pos int) (val, *sqlErr) {
	if l.null() || r.null() {
		return vNullOf("numeric"), nil
	}
	if l.unknownLit() && r.unknownLit() {
		return null, &sqlErr{class: "AmbiguousFunction", msg: fmt.Sprintf("operator is not unique: unknown %s unknown", op), pos: pos, hint: "Could not choose a best candidate operator. You might need to add explicit type casts."}
	}
	l, r, err := unify(l, r, op, pos)
	if err != nil {
		return null, err
	}
	if !l.numeric() || !r.numeric() {
		return null, noOp(op, l.typ, r.typ, pos)
	}
	if l.k == vInt && r.k == vInt {
		a, b := l.i, r.i
		var n int64
		switch op {
		case "+":
			n = a + b
		case "-":
			n = a - b
		case "*":
			n = a * b
		case "/", "%":
			if b == 0 {
				return null, &sqlErr{class: "DivisionByZero", msg: "division by zero", pos: -1}
			}
			if op == "/" {
				n = a / b
			} else {
				n = a % b
			}
		}
		typ := l.typ
		if r.typ == "bigint" {
			typ = "bigint"
		}
		return val{k: vInt, i: n, typ: typ}, nil
	}
	a, b := l.float(), r.float()
	var f float64
	switch op {
	case "+":
		f = a + b
	case "-":
		f = a - b
	case "*":
		f = a * b
	case "/", "%":
		if b == 0 {
			return null, &sqlErr{class: "DivisionByZero", msg: "division by zero", pos: -1}
		}
		if op == "/" {
			f = a / b
		} else {
			f = math.Mod(a, b)
		}
	}
	return vNumeric(f), nil
}

// like matches SQL LIKE patterns (% and _, backslash escapes) without regexps.
func like(s, p string, ci bool) bool {
	if ci {
		s, p = strings.ToLower(s), strings.ToLower(p)
	}
	si, pi := 0, 0
	star, mark := -1, 0
	for si < len(s) {
		switch {
		case pi < len(p) && p[pi] == '\\' && pi+1 < len(p) && p[pi+1] == s[si]:
			si++
			pi += 2
		case pi < len(p) && (p[pi] == '_' || (p[pi] == s[si] && p[pi] != '%' && p[pi] != '\\')):
			si++
			pi++
		case pi < len(p) && p[pi] == '%':
			star, mark = pi, si
			pi++
		case star >= 0:
			pi = star + 1
			mark++
			si = mark
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '%' {
		pi++
	}
	return pi == len(p)
}

func normType(t string) string {
	t = strings.ToLower(t)
	switch t {
	case "int", "int4", "integer", "serial":
		return "integer"
	case "int8", "bigint", "bigserial":
		return "bigint"
	case "int2", "smallint":
		return "smallint"
	case "text", "citext":
		return "text"
	case "varchar", "character varying":
		return "character varying"
	case "char", "character", "bpchar":
		return "character"
	case "numeric", "decimal":
		return "numeric"
	case "float", "float8", "double precision", "real", "float4":
		return "double precision"
	case "bool", "boolean":
		return "boolean"
	case "uuid", "date", "name", "json", "jsonb", "inet", "oid", "regclass", "bytea":
		return t
	case "timestamp", "timestamptz":
		return "timestamp without time zone"
	}
	if strings.HasSuffix(t, "[]") {
		return "text[]"
	}
	return ""
}

func castVal(v val, typ string, pos int) (val, *sqlErr) {
	t := normType(typ)
	if t == "" {
		return null, &sqlErr{class: "UndefinedObject", msg: fmt.Sprintf("type %q does not exist", typ), pos: pos}
	}
	if v.null() {
		return vNullOf(t), nil
	}
	if v.k == vVoid {
		return null, &sqlErr{class: "CannotCoerce", msg: "cannot cast type void to " + t, pos: pos}
	}
	bad := func() (val, *sqlErr) {
		return null, &sqlErr{class: "InvalidTextRepresentation", msg: fmt.Sprintf("invalid input syntax for type %s: %q", t, v.text()), pos: pos}
	}
	switch category(t) {
	case "N":
		switch v.k {
		case vInt, vNum:
			if t == "numeric" || t == "double precision" {
				return val{k: vNum, f: v.float(), typ: t}, nil
			}
			return val{k: vInt, i: int64(math.Round(v.float())), typ: t}, nil
		case vBool:
			if t == "integer" {
				return vInt64(int64(b2f(v.b))), nil
			}
			return null, &sqlErr{class: "CannotCoerce", msg: fmt.Sprintf("cannot cast type boolean to %s", t), pos: pos}
		}
		s := strings.TrimSpace(v.s)
		if t == "numeric" || t == "double precision" {
			f, err := strconv.ParseFloat(s, 64)
			if err != nil {
				return bad()
			}
			return val{k: vNum, f: f, typ: t}, nil
		}
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return bad()
		}
		if t == "integer" && (n > math.MaxInt32 || n < math.MinInt32) {
			return null, &sqlErr{class: "NumericValueOutOfRange", msg: fmt.Sprintf("value %q is out of range for type integer", s), pos: pos}
		}
		return val{k: vInt, i: n, typ: t}, nil
	case "B":
		if v.k == vBool {
			return v, nil
		}
		if v.k == vInt {
			return vBoolean(v.i != 0), nil
		}
		switch strings.ToLower(strings.TrimSpace(v.text())) {
		case "t", "true", "y", "yes", "on", "1":
			return vBoolean(true), nil
		case "f", "false", "n", "no", "off", "0":
			return vBoolean(false), nil
		}
		return bad()
	case "U":
		if !isText(v.typ) && v.typ != "uuid" {
			return null, &sqlErr{class: "CannotCoerce", msg: fmt.Sprintf("cannot cast type %s to uuid", v.typ), pos: pos}
		}
		u, msg := normUUID(v.text())
		if msg != "" {
			return bad()
		}
		return vStr(u, "uuid"), nil
	case "D":
		s := strings.TrimSpace(v.text())
		if len(s) < 8 || s[4] != '-' || s[0] < '0' || s[0] > '9' {
			if strings.EqualFold(s, "now") {
				return vStr(pgTime(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)), t), nil
			}
			return bad()
		}
		return vStr(s, t), nil
	}
	if v.k == vBool && (t == "text" || t == "character varying" || t == "character") {
		return vStr(v.text(), t), nil
	}
	return vStr(v.text(), t), nil
}

func unionType(a, b string) (string, bool) {
	switch {
	case a == b:
		if a == "unknown" {
			return "text", true
		}
		return a, true
	case a == "unknown":
		return b, true
	case b == "unknown":
		return a, true
	}
	ca, cb := category(a), category(b)
	if ca != cb {
		return "", false
	}
	if ca == "N" {
		order := []string{"smallint", "integer", "bigint", "oid", "numeric", "real", "double precision"}
		ia, ib := 0, 0
		for i, t := range order {
			if t == a {
				ia = i
			}
			if t == b {
				ib = i
			}
		}
		if ia > ib {
			return a, true
		}
		return b, true
	}
	if ca == "S" {
		return "text", true
	}
	return a, true
}

func (e *exec) typeOf(n node, sc *scope) string {
	switch x := n.(type) {
	case *litNode:
		return x.v.typ
	case *colNode:
		for s := sc; s != nil; s = s.parent {
			for _, c := range s.cols {
				if c.name == x.name && (x.table == "" || x.table == c.table) {
					return c.typ
				}
			}
		}
		return "unknown"
	case *castNode:
		if t := normType(x.typ); t != "" {
			return t
		}
		return "unknown"
	case *binNode:
		switch x.op {
		case "||":
			return "text"
		case "+", "-", "*", "/", "%":
			l, r := e.typeOf(x.l, sc), e.typeOf(x.r, sc)
			if l == "numeric" || r == "numeric" || l == "double precision" || r == "double precision" {
				return "numeric"
			}
			if l == "bigint" || r == "bigint" {
				return "bigint"
			}
			return "integer"
		}
		return "boolean"
	case *unaryNode:
		if x.op == "not" {
			return "boolean"
		}
		return e.typeOf(x.x, sc)
	case *funcNode:
		switch x.name {
		case "count":
			return "bigint"
		case "length", "char_length", "character_length", "octet_length", "ascii", "strpos", "position", "pg_backend_pid", "inet_server_port":
			return "integer"
		case "sum", "avg", "round", "floor", "ceil", "abs", "pg_database_size", "pg_relation_size", "pg_total_relation_size":
			return "numeric"
		case "random":
			return "double precision"
		case "min", "max", "coalesce", "nullif", "greatest", "least":
			if len(x.args) > 0 {
				return e.typeOf(x.args[0], sc)
			}
		case "current_database", "current_catalog", "current_user", "session_user", "user", "current_role", "current_schema":
			return "name"
		case "pg_sleep":
			return "void"
		case "now", "current_timestamp", "localtimestamp", "statement_timestamp", "transaction_timestamp", "clock_timestamp":
			return "timestamp with time zone"
		case "current_date":
			return "date"
		case "inet_server_addr", "inet_client_addr":
			return "inet"
		case "has_table_privilege", "has_database_privilege", "has_schema_privilege", "bool_and", "bool_or", "every":
			return "boolean"
		case "array_agg":
			return "text[]"
		case "json_agg", "json_build_object", "row_to_json", "to_json":
			return "json"
		}
		return "text"
	case *caseNode:
		for _, w := range x.whens {
			if t := e.typeOf(w[1], sc); t != "unknown" {
				return t
			}
		}
		if x.els != nil {
			return e.typeOf(x.els, sc)
		}
		return "text"
	case *subNode:
		if len(x.q.selects) == 0 || len(x.q.selects[0].items) == 0 {
			return "unknown"
		}
		s := x.q.selects[0]
		var cols []relCol
		for _, f := range s.from {
			if t := e.db.lookup(f.schema, f.name); t != nil {
				alias := f.alias
				if alias == "" {
					alias = t.name
				}
				for _, c := range t.cols {
					cols = append(cols, relCol{table: alias, name: c.name, typ: c.typ})
				}
			}
		}
		if s.items[0].star {
			if len(cols) > 0 {
				return cols[0].typ
			}
			return "unknown"
		}
		return e.typeOf(s.items[0].e, &scope{cols: cols, parent: sc})
	}
	return "boolean"
}

// Functions

func (e *exec) argVals(f *funcNode, sc *scope) ([]val, *sqlErr) {
	out := make([]val, len(f.args))
	for i, a := range f.args {
		v, err := e.eval(a, sc)
		if err != nil {
			return nil, err
		}
		out[i] = v
	}
	return out, nil
}

func (e *exec) noFunc(f *funcNode, sc *scope) *sqlErr {
	var ts []string
	for _, a := range f.args {
		t := e.typeOf(a, sc)
		ts = append(ts, t)
	}
	return &sqlErr{class: "UndefinedFunction", msg: fmt.Sprintf("function %s(%s) does not exist", f.name, strings.Join(ts, ", ")), pos: f.pos,
		hint: "No function matches the given name and argument types. You might need to add explicit type casts."}
}

var deniedFuncs = map[string]bool{"pg_read_file": true, "pg_read_binary_file": true, "pg_ls_dir": true, "pg_stat_file": true, "lo_import": true, "lo_export": true, "lo_get": true,
	"dblink": true, "dblink_exec": true, "dblink_connect": true, "pg_terminate_backend": true, "pg_cancel_backend": true, "pg_reload_conf": true, "pg_ls_logdir": true, "pg_ls_waldir": true,
	"pg_execute_server_program": true, "pg_file_write": true, "set_config": true, "pg_rotate_logfile": true}

func (e *exec) call(f *funcNode, sc *scope) (val, *sqlErr) {
	w := e.db.d.world
	if aggs[f.name] {
		return e.aggregate(f, sc)
	}
	if deniedFuncs[f.name] {
		return null, &sqlErr{class: "InsufficientPrivilege", msg: "permission denied for function " + f.name, pos: -1}
	}
	args, err := e.argVals(f, sc)
	if err != nil {
		return null, err
	}
	textArg := func(i int) (string, bool, *sqlErr) {
		if i >= len(args) {
			return "", false, e.noFunc(f, sc)
		}
		a := args[i]
		if a.null() {
			return "", false, nil
		}
		if !isText(a.typ) && a.typ != "uuid" && a.typ != "timestamp without time zone" && a.typ != "timestamp with time zone" && a.typ != "date" {
			return "", false, e.noFunc(f, sc)
		}
		return a.s, true, nil
	}
	intArg := func(i int) (int64, bool, *sqlErr) {
		if i >= len(args) {
			return 0, false, e.noFunc(f, sc)
		}
		a := args[i]
		if a.null() {
			return 0, false, nil
		}
		if a.unknownLit() {
			cv, err := castVal(a, "integer", -1)
			if err != nil {
				return 0, false, err
			}
			a = cv
		}
		if !a.numeric() {
			return 0, false, e.noFunc(f, sc)
		}
		return int64(a.float()), true, nil
	}
	nullOf := func(t string) (val, *sqlErr) { return vNullOf(t), nil }
	switch f.name {
	case "version":
		return vTxt("PostgreSQL " + w.dbVersion + " on x86_64-pc-linux-gnu, compiled by gcc (Debian 12.2.0-14) 12.2.0, 64-bit"), nil
	case "current_database", "current_catalog":
		return vStr(w.dbName, "name"), nil
	case "current_user", "session_user", "user", "current_role":
		return vStr(w.dbUser, "name"), nil
	case "current_schema":
		return vStr("public", "name"), nil
	case "now", "current_timestamp", "localtimestamp", "statement_timestamp", "transaction_timestamp", "clock_timestamp":
		return vStr(pgTime(w.anchor)+"+00", "timestamp with time zone"), nil
	case "current_date":
		return vStr(w.anchor.Format("2006-01-02"), "date"), nil
	case "inet_server_addr":
		return vStr(strings.Replace(w.privateIP, "10.0.", "10.0.1", 1), "inet"), nil
	case "inet_client_addr":
		return vStr(w.privateIP, "inet"), nil
	case "inet_server_port":
		return vInt64(5432), nil
	case "pg_backend_pid":
		return vInt64(int64(1000 + e.db.d.seed.rng("pid").IntN(60000))), nil
	case "pg_sleep":
		if len(args) != 1 {
			return null, e.noFunc(f, sc)
		}
		a := args[0]
		if a.unknownLit() {
			if a, err = castVal(a, "double precision", -1); err != nil {
				return null, err
			}
		}
		if !a.null() && !a.numeric() {
			return null, e.noFunc(f, sc)
		}
		e.addSleep(a.float())
		return val{k: vVoid, typ: "void"}, nil
	case "length", "char_length", "character_length", "octet_length":
		s, ok, err := textArg(0)
		if err != nil || !ok {
			return vNullOf("integer"), err
		}
		if f.name == "octet_length" {
			return vInt64(int64(len(s))), nil
		}
		return vInt64(int64(utf8.RuneCountInString(s))), nil
	case "substring", "substr":
		s, ok, err := textArg(0)
		if err != nil || !ok {
			return vNullOf("text"), err
		}
		from, ok, err := intArg(1)
		if err != nil || !ok {
			return vNullOf("text"), err
		}
		rs := []rune(s)
		start := from - 1
		end := int64(len(rs))
		if len(args) > 2 {
			n, ok, err := intArg(2)
			if err != nil || !ok {
				return vNullOf("text"), err
			}
			if n < 0 {
				return null, &sqlErr{class: "SubstringError", msg: "negative substring length not allowed", pos: -1}
			}
			end = start + n
		}
		start = max(start, 0)
		end = min(end, int64(len(rs)))
		if start >= end {
			return vTxt(""), nil
		}
		return vTxt(string(rs[start:end])), nil
	case "left", "right":
		s, ok, err := textArg(0)
		if err != nil || !ok {
			return vNullOf("text"), err
		}
		n, ok, err := intArg(1)
		if err != nil || !ok {
			return vNullOf("text"), err
		}
		rs := []rune(s)
		k := int(n)
		if k < 0 {
			k = max(len(rs)+k, 0)
		}
		k = min(k, len(rs))
		if f.name == "left" {
			return vTxt(string(rs[:k])), nil
		}
		return vTxt(string(rs[len(rs)-k:])), nil
	case "ascii":
		s, ok, err := textArg(0)
		if err != nil || !ok {
			return vNullOf("integer"), err
		}
		if s == "" {
			return vInt64(0), nil
		}
		r, _ := utf8.DecodeRuneInString(s)
		return vInt64(int64(r)), nil
	case "chr":
		n, ok, err := intArg(0)
		if err != nil || !ok {
			return vNullOf("text"), err
		}
		if n == 0 {
			return null, &sqlErr{class: "ProgramLimitExceeded", msg: "null character not permitted", pos: -1}
		}
		if n < 0 || n > 0x10FFFF {
			return null, &sqlErr{class: "ProgramLimitExceeded", msg: "requested character too large for encoding: " + strconv.FormatInt(n, 10), pos: -1}
		}
		return vTxt(string(rune(n))), nil
	case "lower", "upper", "md5", "reverse", "initcap", "quote_ident", "quote_literal", "quote_nullable", "trim", "btrim", "ltrim", "rtrim", "to_hex":
		if f.name == "to_hex" {
			n, ok, err := intArg(0)
			if err != nil || !ok {
				return vNullOf("text"), err
			}
			return vTxt(strconv.FormatInt(n, 16)), nil
		}
		if f.name == "quote_nullable" && len(args) == 1 && args[0].null() {
			return vTxt("NULL"), nil
		}
		s, ok, err := textArg(0)
		if err != nil || !ok {
			return vNullOf("text"), err
		}
		switch f.name {
		case "lower":
			s = strings.ToLower(s)
		case "upper":
			s = strings.ToUpper(s)
		case "md5":
			h := md5.Sum([]byte(s))
			s = hex.EncodeToString(h[:])
		case "reverse":
			rs := []rune(s)
			for i, j := 0, len(rs)-1; i < j; i, j = i+1, j-1 {
				rs[i], rs[j] = rs[j], rs[i]
			}
			s = string(rs)
		case "initcap":
			s = titleWords(strings.ToLower(s))
		case "quote_ident":
			s = `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
		case "quote_literal", "quote_nullable":
			s = "'" + strings.ReplaceAll(s, "'", "''") + "'"
		case "trim", "btrim":
			s = strings.TrimSpace(s)
		case "ltrim":
			s = strings.TrimLeft(s, " ")
		case "rtrim":
			s = strings.TrimRight(s, " ")
		}
		return vTxt(s), nil
	case "replace":
		s, ok1, err := textArg(0)
		if err != nil {
			return null, err
		}
		a, ok2, err := textArg(1)
		if err != nil {
			return null, err
		}
		b, ok3, err := textArg(2)
		if err != nil {
			return null, err
		}
		if !ok1 || !ok2 || !ok3 {
			return nullOf("text")
		}
		if a == "" {
			return vTxt(s), nil
		}
		out := strings.ReplaceAll(s, a, b)
		if len(out) > maxText {
			return null, &sqlErr{class: "ProgramLimitExceeded", msg: "out of memory", pos: -1}
		}
		return vTxt(out), nil
	case "repeat":
		s, ok, err := textArg(0)
		if err != nil || !ok {
			return vNullOf("text"), err
		}
		n, ok, err := intArg(1)
		if err != nil || !ok {
			return vNullOf("text"), err
		}
		if n <= 0 {
			return vTxt(""), nil
		}
		if int64(len(s))*n > maxText {
			return null, &sqlErr{class: "ProgramLimitExceeded", msg: "requested length too large", pos: -1}
		}
		return vTxt(strings.Repeat(s, int(n))), nil
	case "strpos", "position":
		a, ok1, err := textArg(0)
		if err != nil {
			return null, err
		}
		b, ok2, err := textArg(1)
		if err != nil {
			return null, err
		}
		if !ok1 || !ok2 {
			return nullOf("integer")
		}
		if f.name == "position" { // POSITION(sub IN str)
			a, b = b, a
		}
		i := strings.Index(a, b)
		if i < 0 {
			return vInt64(0), nil
		}
		return vInt64(int64(utf8.RuneCountInString(a[:i]) + 1)), nil
	case "concat", "concat_ws":
		var parts []string
		sep := ""
		for i, a := range args {
			if f.name == "concat_ws" && i == 0 {
				if a.null() {
					return nullOf("text")
				}
				sep = a.text()
				continue
			}
			if !a.null() {
				parts = append(parts, a.text())
			}
		}
		return vTxt(strings.Join(parts, sep)), nil
	case "coalesce":
		for _, a := range args {
			if !a.null() {
				return a, nil
			}
		}
		return null, nil
	case "nullif":
		if len(args) != 2 {
			return null, e.noFunc(f, sc)
		}
		c, err := compare("=", args[0], args[1], -1)
		if err != nil {
			return null, err
		}
		if !c.null() && c.b {
			return vNullOf(args[0].typ), nil
		}
		return args[0], nil
	case "greatest", "least":
		var best val
		for _, a := range args {
			if a.null() {
				continue
			}
			if best.k == vNull {
				best = a
				continue
			}
			c := cmpSort(a, best)
			if (f.name == "greatest" && c > 0) || (f.name == "least" && c < 0) {
				best = a
			}
		}
		return best, nil
	case "abs", "floor", "ceil", "ceiling", "round":
		if len(args) < 1 || args[0].null() {
			return nullOf("numeric")
		}
		a := args[0]
		if !a.numeric() {
			return null, e.noFunc(f, sc)
		}
		x := a.float()
		switch f.name {
		case "abs":
			x = math.Abs(x)
		case "floor":
			x = math.Floor(x)
		case "ceil", "ceiling":
			x = math.Ceil(x)
		case "round":
			x = math.Round(x)
		}
		if a.k == vInt {
			return val{k: vInt, i: int64(x), typ: a.typ}, nil
		}
		return vNumeric(x), nil
	case "random":
		return val{k: vNum, f: e.rnd.Float64(), typ: "double precision"}, nil
	case "has_table_privilege", "has_database_privilege", "has_schema_privilege":
		for _, a := range args {
			if strings.Contains(strings.ToLower(a.text()), "pg_shadow") || strings.Contains(strings.ToUpper(a.text()), "INSERT") || strings.Contains(strings.ToUpper(a.text()), "UPDATE") || strings.Contains(strings.ToUpper(a.text()), "DELETE") {
				return vBoolean(false), nil
			}
		}
		return vBoolean(true), nil
	case "pg_database_size", "pg_total_relation_size", "pg_relation_size":
		return vBig(int64(2_300_000_000 + e.db.d.seed.rng("dbsize").IntN(400_000_000))), nil
	case "obj_description", "col_description":
		return nullOf("text")
	case "json_build_object":
		m := map[string]any{}
		for i := 0; i+1 < len(args); i += 2 {
			m[args[i].text()] = args[i+1].json()
		}
		return vStr(string(marshal(m)), "json"), nil
	case "to_json", "row_to_json":
		if len(args) != 1 {
			return null, e.noFunc(f, sc)
		}
		return vStr(string(marshal(args[0].json())), "json"), nil
	case "crypt":
		// pgcrypto crypt(password, stored_hash) == stored_hash iff the
		// password is right; the decoy admin login is built on it.
		p, ok1, err := textArg(0)
		if err != nil {
			return null, err
		}
		h, ok2, err := textArg(1)
		if err != nil {
			return null, err
		}
		if !ok1 || !ok2 {
			return nullOf("text")
		}
		for _, a := range w.accounts {
			if a.hash == h && a.password == p {
				return vTxt(h), nil
			}
		}
		return vTxt("$2b$12$" + e.db.d.seed.hex(53, "crypt", p, h)[:53]), nil
	case "gen_salt":
		return vTxt("$2b$12$" + e.db.d.seed.hex(22, "salt")), nil
	}
	return null, e.noFunc(f, sc)
}

func (e *exec) aggregate(f *funcNode, sc *scope) (val, *sqlErr) {
	if sc == nil || sc.group == nil {
		if e.inWhere {
			return null, &sqlErr{class: "GroupingError", msg: "aggregate functions are not allowed in WHERE", pos: f.pos}
		}
		return null, &sqlErr{class: "GroupingError", msg: "aggregate function calls cannot be nested", pos: f.pos}
	}
	if f.name == "count" && f.star {
		return vBig(int64(len(sc.group))), nil
	}
	if len(f.args) == 0 {
		return null, e.noFunc(f, sc)
	}
	var vals []val
	seen := map[string]bool{}
	var sep val
	for _, row := range sc.group {
		rs := &scope{cols: sc.cols, row: row, parent: sc.parent, level: sc.level}
		v, err := e.eval(f.args[0], rs)
		if err != nil {
			return null, err
		}
		if f.name == "string_agg" && len(f.args) > 1 && sep.k == vNull {
			if sep, err = e.eval(f.args[1], rs); err != nil {
				return null, err
			}
		}
		if v.null() {
			continue
		}
		if f.distinct {
			if seen[v.key()] {
				continue
			}
			seen[v.key()] = true
		}
		vals = append(vals, v)
	}
	typ := e.typeOf(f.args[0], sc)
	switch f.name {
	case "count":
		return vBig(int64(len(vals))), nil
	case "sum", "avg":
		if len(vals) == 0 {
			return vNullOf("numeric"), nil
		}
		s := 0.0
		for _, v := range vals {
			if v.unknownLit() || !v.numeric() {
				return null, e.noFunc(f, sc)
			}
			s += v.float()
		}
		if f.name == "avg" {
			s /= float64(len(vals))
		}
		if f.name == "sum" && vals[0].k == vInt {
			return vBig(int64(s)), nil
		}
		return vNumeric(s), nil
	case "min", "max":
		if len(vals) == 0 {
			return vNullOf(typ), nil
		}
		best := vals[0]
		for _, v := range vals[1:] {
			c := cmpSort(v, best)
			if (f.name == "max" && c > 0) || (f.name == "min" && c < 0) {
				best = v
			}
		}
		return best, nil
	case "string_agg", "array_agg", "json_agg":
		if len(vals) == 0 {
			return vNullOf("text"), nil
		}
		if f.name == "string_agg" && (len(f.args) < 2 || !isText(typ) && typ != "unknown") {
			return null, e.noFunc(f, sc)
		}
		parts := make([]string, len(vals))
		size := 0
		for i, v := range vals {
			parts[i] = v.text()
			size += len(parts[i]) + 1
			if size > maxText {
				return null, &sqlErr{class: "ProgramLimitExceeded", msg: "out of memory", pos: -1, hint: "Cannot enlarge string buffer containing 1048576 bytes by 64 more bytes."}
			}
		}
		switch f.name {
		case "string_agg":
			return vTxt(strings.Join(parts, sep.text())), nil
		case "json_agg":
			js := make([]any, len(vals))
			for i, v := range vals {
				js[i] = v.json()
			}
			return vStr(string(marshal(js)), "json"), nil
		}
		return vStr("{"+strings.Join(parts, ",")+"}", "text[]"), nil
	case "bool_and", "bool_or", "every":
		if len(vals) == 0 {
			return vNullOf("boolean"), nil
		}
		r := f.name != "bool_or"
		for _, v := range vals {
			if v.k != vBool {
				return null, e.noFunc(f, sc)
			}
			if f.name == "bool_or" {
				r = r || v.b
			} else {
				r = r && v.b
			}
		}
		return vBoolean(r), nil
	}
	return null, e.noFunc(f, sc)
}
