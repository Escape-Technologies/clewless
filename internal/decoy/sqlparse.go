// SPDX-License-Identifier: MIT

package decoy

import (
	"fmt"
	"strconv"
	"strings"
)

// A deliberately small PostgreSQL dialect: enough SELECT (UNION, subqueries,
// CASE, CAST, LIKE, IN, aggregates, joins, ORDER BY/LIMIT/OFFSET) for the
// payloads sqlmap and LLM agents send, and errors worded like PostgreSQL's
// for everything else.

type sqlErr struct {
	class string // psycopg2 error class, e.g. "SyntaxError"
	msg   string
	pos   int // byte offset into the query, -1 when unknown
	hint  string
}

func (e *sqlErr) Error() string { return e.msg }

func synErr(pos int, near string) *sqlErr {
	if near == "" {
		return &sqlErr{class: "SyntaxError", msg: "syntax error at end of input", pos: pos}
	}
	return &sqlErr{class: "SyntaxError", msg: fmt.Sprintf("syntax error at or near %q", near), pos: pos}
}

type tkind uint8

const (
	tEOF tkind = iota
	tIdent
	tQIdent
	tNum
	tStr
	tOp
	tParam
)

type token struct {
	k   tkind
	s   string // identifiers lowercased, strings unescaped
	raw string
	pos int
}

func lex(q string) ([]token, *sqlErr) {
	var out []token
	i := 0
	for i < len(q) {
		c := q[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f':
			i++
		case c == '-' && i+1 < len(q) && q[i+1] == '-':
			for i < len(q) && q[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < len(q) && q[i+1] == '*':
			end := strings.Index(q[i+2:], "*/")
			if end < 0 {
				return nil, &sqlErr{class: "SyntaxError", msg: fmt.Sprintf("unterminated /* comment at or near %q", q[i:]), pos: i}
			}
			i += end + 4
		case c == '\'' || ((c == 'e' || c == 'E') && i+1 < len(q) && q[i+1] == '\''):
			start := i
			esc := c != '\''
			if esc {
				i++
			}
			i++
			var b strings.Builder
			closed := false
			for i < len(q) {
				if esc && q[i] == '\\' && i+1 < len(q) {
					b.WriteByte(unescape(q[i+1]))
					i += 2
					continue
				}
				if q[i] == '\'' {
					if i+1 < len(q) && q[i+1] == '\'' {
						b.WriteByte('\'')
						i += 2
						continue
					}
					i++
					closed = true
					break
				}
				b.WriteByte(q[i])
				i++
			}
			if !closed {
				return nil, &sqlErr{class: "SyntaxError", msg: fmt.Sprintf("unterminated quoted string at or near %q", q[start:]), pos: start}
			}
			out = append(out, token{k: tStr, s: b.String(), raw: q[start:i], pos: start})
		case c == '$' && i+1 < len(q) && (q[i+1] == '$' || isIdentStart(q[i+1])):
			start := i
			j := i + 1
			for j < len(q) && q[j] != '$' && isIdentPart(q[j]) {
				j++
			}
			if j >= len(q) || q[j] != '$' {
				return nil, synErr(start, "$")
			}
			tag := q[i : j+1]
			end := strings.Index(q[j+1:], tag)
			if end < 0 {
				return nil, &sqlErr{class: "SyntaxError", msg: fmt.Sprintf("unterminated dollar-quoted string at or near %q", q[start:]), pos: start}
			}
			body := q[j+1 : j+1+end]
			i = j + 1 + end + len(tag)
			out = append(out, token{k: tStr, s: body, raw: q[start:i], pos: start})
		case c == '$' && i+1 < len(q) && q[i+1] >= '0' && q[i+1] <= '9':
			start := i
			i++
			for i < len(q) && q[i] >= '0' && q[i] <= '9' {
				i++
			}
			out = append(out, token{k: tParam, s: q[start:i], raw: q[start:i], pos: start})
		case c == '"':
			start := i
			end := strings.IndexByte(q[i+1:], '"')
			if end < 0 {
				return nil, &sqlErr{class: "SyntaxError", msg: fmt.Sprintf("unterminated quoted identifier at or near %q", q[start:]), pos: start}
			}
			i += end + 2
			out = append(out, token{k: tQIdent, s: q[start+1 : i-1], raw: q[start:i], pos: start})
		case c >= '0' && c <= '9' || (c == '.' && i+1 < len(q) && q[i+1] >= '0' && q[i+1] <= '9'):
			start := i
			for i < len(q) && (q[i] >= '0' && q[i] <= '9' || q[i] == '.') {
				i++
			}
			if i < len(q) && (q[i] == 'e' || q[i] == 'E') {
				j := i + 1
				if j < len(q) && (q[j] == '+' || q[j] == '-') {
					j++
				}
				if j < len(q) && q[j] >= '0' && q[j] <= '9' {
					i = j
					for i < len(q) && q[i] >= '0' && q[i] <= '9' {
						i++
					}
				}
			}
			if i < len(q) && isIdentStart(q[i]) {
				// PostgreSQL rejects "1union" style junk after a number.
				j := i
				for j < len(q) && isIdentPart(q[j]) {
					j++
				}
				return nil, &sqlErr{class: "SyntaxError", msg: fmt.Sprintf("trailing junk after numeric literal at or near %q", q[start:j]), pos: start}
			}
			out = append(out, token{k: tNum, s: q[start:i], raw: q[start:i], pos: start})
		case isIdentStart(c):
			start := i
			for i < len(q) && isIdentPart(q[i]) {
				i++
			}
			out = append(out, token{k: tIdent, s: strings.ToLower(q[start:i]), raw: q[start:i], pos: start})
		default:
			start := i
			two := ""
			if i+1 < len(q) {
				two = q[i : i+2]
			}
			switch two {
			case "::", "<=", ">=", "<>", "!=", "||":
				i += 2
				out = append(out, token{k: tOp, s: two, raw: two, pos: start})
				continue
			}
			i++
			out = append(out, token{k: tOp, s: string(c), raw: string(c), pos: start})
		}
	}
	out = append(out, token{k: tEOF, pos: len(q)})
	return out, nil
}

func unescape(c byte) byte {
	switch c {
	case 'n':
		return '\n'
	case 't':
		return '\t'
	case 'r':
		return '\r'
	}
	return c
}

func isIdentStart(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
}
func isIdentPart(c byte) bool { return isIdentStart(c) || c >= '0' && c <= '9' || c == '$' }

// AST

type node interface{}

type (
	litNode struct{ v val }
	colNode struct {
		table, name string
		pos         int
	}
	unaryNode struct {
		op string
		x  node
	}
	binNode struct {
		op   string
		l, r node
		pos  int
	}
	funcNode struct {
		name     string
		args     []node
		star     bool
		distinct bool
		pos      int
	}
	castNode struct {
		x   node
		typ string
		pos int
	}
	caseNode struct {
		operand node
		whens   [][2]node
		els     node
	}
	subNode    struct{ q *query }
	existsNode struct{ q *query }
	inNode     struct {
		x    node
		list []node
		q    *query
		not  bool
		pos  int
	}
	isNode struct {
		x    node
		not  bool
		what string // "null", "true", "false"
	}
	betweenNode struct {
		x, lo, hi node
		not       bool
		pos       int
	}
	likeNode struct {
		x, pat  node
		ci, not bool
		pos     int
	}
)

type selItem struct {
	e     node
	alias string
	star  bool
	table string // for t.*
}

type fromItem struct {
	schema, name, alias string
	fn                  *funcNode
	sub                 *query
	on                  node // join condition
	pos                 int
}

type selectStmt struct {
	distinct bool
	items    []selItem
	from     []fromItem
	where    node
	groupBy  []node
	having   node
	pos      int
}

type orderItem struct {
	e    node
	desc bool
}

type query struct {
	selects []*selectStmt
	orderBy []orderItem
	limit   node
	offset  node
}

type parser struct {
	toks []token
	i    int
}

var reserved = map[string]bool{"select": true, "from": true, "where": true, "and": true, "or": true, "not": true, "union": true, "all": true, "order": true, "by": true,
	"limit": true, "offset": true, "as": true, "on": true, "join": true, "inner": true, "left": true, "right": true, "full": true, "cross": true, "case": true, "when": true, "then": true,
	"else": true, "end": true, "is": true, "null": true, "true": true, "false": true, "in": true, "like": true, "ilike": true, "between": true, "group": true, "having": true,
	"distinct": true, "asc": true, "desc": true, "intersect": true, "except": true, "into": true, "using": true, "fetch": true, "for": true, "window": true}

func (p *parser) peek() token { return p.toks[p.i] }
func (p *parser) next() token {
	t := p.toks[p.i]
	if t.k != tEOF {
		p.i++
	}
	return t
}
func (p *parser) kw(s string) bool { t := p.peek(); return t.k == tIdent && t.s == s }
func (p *parser) op(s string) bool { t := p.peek(); return t.k == tOp && t.s == s }
func (p *parser) acceptKw(s string) bool {
	if p.kw(s) {
		p.i++
		return true
	}
	return false
}
func (p *parser) acceptOp(s string) bool {
	if p.op(s) {
		p.i++
		return true
	}
	return false
}
func (p *parser) fail() *sqlErr {
	t := p.peek()
	if t.k == tEOF {
		return synErr(t.pos, "")
	}
	return synErr(t.pos, t.raw)
}
func (p *parser) expectKw(s string) *sqlErr {
	if !p.acceptKw(s) {
		return p.fail()
	}
	return nil
}
func (p *parser) expectOp(s string) *sqlErr {
	if !p.acceptOp(s) {
		return p.fail()
	}
	return nil
}

// stmt is one statement of a possibly stacked query: a parsed SELECT, or the
// leading keyword of something the read-only replica refuses.
type stmt struct {
	q    *query
	verb string
	pos  int
}

func parseSQL(q string) ([]stmt, *sqlErr) {
	toks, err := lex(q)
	if err != nil {
		return nil, err
	}
	p := &parser{toks: toks}
	var out []stmt
	for {
		for p.acceptOp(";") {
		}
		t := p.peek()
		if t.k == tEOF {
			break
		}
		switch {
		case t.k == tIdent && (t.s == "select" || t.s == "with" || t.s == "values" || t.s == "table"):
			if t.s != "select" {
				return nil, &sqlErr{class: "FeatureNotSupported", msg: fmt.Sprintf("%s is not supported by this connection", strings.ToUpper(t.s)), pos: t.pos}
			}
			qq, err := p.query()
			if err != nil {
				return nil, err
			}
			out = append(out, stmt{q: qq, pos: t.pos})
		case t.k == tOp && t.s == "(":
			qq, err := p.query()
			if err != nil {
				return nil, err
			}
			out = append(out, stmt{q: qq, pos: t.pos})
		case t.k == tIdent && writeVerbs[t.s]:
			out = append(out, stmt{verb: t.s, pos: t.pos})
			depth := 0
			for {
				x := p.peek()
				if x.k == tEOF || (x.k == tOp && x.s == ";" && depth == 0) {
					break
				}
				if x.k == tOp && x.s == "(" {
					depth++
				}
				if x.k == tOp && x.s == ")" {
					depth--
				}
				p.next()
			}
		default:
			return nil, synErr(t.pos, t.raw)
		}
		if !p.op(";") && p.peek().k != tEOF {
			return nil, p.fail()
		}
	}
	if len(out) == 0 {
		return nil, &sqlErr{class: "ProgrammingError", msg: "can't execute an empty query", pos: -1}
	}
	return out, nil
}

var writeVerbs = map[string]bool{"insert": true, "update": true, "delete": true, "drop": true, "create": true, "alter": true, "truncate": true, "grant": true, "revoke": true, "copy": true, "set": true, "show": true, "begin": true, "commit": true, "rollback": true, "do": true, "call": true, "explain": true, "lock": true, "vacuum": true}

func (p *parser) query() (*query, *sqlErr) {
	q := &query{}
	for {
		var s *selectStmt
		if p.acceptOp("(") {
			inner, err := p.query()
			if err != nil {
				return nil, err
			}
			if err := p.expectOp(")"); err != nil {
				return nil, err
			}
			if len(inner.selects) != 1 || inner.orderBy != nil || inner.limit != nil {
				q.selects = append(q.selects, inner.selects...)
			} else {
				s = inner.selects[0]
			}
		} else {
			var err *sqlErr
			s, err = p.selectStmt()
			if err != nil {
				return nil, err
			}
		}
		if s != nil {
			q.selects = append(q.selects, s)
		}
		if p.kw("intersect") || p.kw("except") {
			return nil, &sqlErr{class: "FeatureNotSupported", msg: strings.ToUpper(p.peek().s) + " is not supported by this connection", pos: p.peek().pos}
		}
		if !p.acceptKw("union") {
			break
		}
		p.acceptKw("all")
		p.acceptKw("distinct")
	}
	if p.acceptKw("order") {
		if err := p.expectKw("by"); err != nil {
			return nil, err
		}
		for {
			e, err := p.expr()
			if err != nil {
				return nil, err
			}
			it := orderItem{e: e}
			if p.acceptKw("desc") {
				it.desc = true
			} else {
				p.acceptKw("asc")
			}
			if p.acceptKw("nulls") {
				if !p.acceptKw("first") && !p.acceptKw("last") {
					return nil, p.fail()
				}
			}
			q.orderBy = append(q.orderBy, it)
			if !p.acceptOp(",") {
				break
			}
		}
	}
	for i := 0; i < 2; i++ {
		if p.acceptKw("limit") {
			if p.acceptKw("all") {
				continue
			}
			e, err := p.expr()
			if err != nil {
				return nil, err
			}
			q.limit = e
		}
		if p.acceptKw("offset") {
			e, err := p.expr()
			if err != nil {
				return nil, err
			}
			q.offset = e
			if !p.acceptKw("rows") {
				p.acceptKw("row")
			}
		}
	}
	return q, nil
}

func (p *parser) selectStmt() (*selectStmt, *sqlErr) {
	t := p.peek()
	if err := p.expectKw("select"); err != nil {
		return nil, err
	}
	s := &selectStmt{pos: t.pos}
	if p.acceptKw("distinct") {
		s.distinct = true
	} else {
		p.acceptKw("all")
	}
	for {
		if p.acceptOp("*") {
			s.items = append(s.items, selItem{star: true})
		} else {
			// t.* needs a lookahead so it is not parsed as multiplication.
			if t := p.peek(); (t.k == tIdent || t.k == tQIdent) && p.toks[p.i+1].k == tOp && p.toks[p.i+1].s == "." && p.toks[p.i+2].k == tOp && p.toks[p.i+2].s == "*" {
				p.i += 3
				s.items = append(s.items, selItem{star: true, table: t.s})
			} else {
				e, err := p.expr()
				if err != nil {
					return nil, err
				}
				it := selItem{e: e}
				if p.acceptKw("as") {
					a := p.next()
					if a.k != tIdent && a.k != tQIdent && a.k != tStr {
						return nil, synErr(a.pos, a.raw)
					}
					it.alias = a.s
				} else if a := p.peek(); a.k == tQIdent || a.k == tIdent && !reserved[a.s] {
					p.next()
					it.alias = a.s
				}
				s.items = append(s.items, it)
			}
		}
		if !p.acceptOp(",") {
			break
		}
	}
	if p.acceptKw("into") {
		return nil, &sqlErr{class: "ReadOnlySqlTransaction", msg: "cannot execute SELECT INTO in a read-only transaction", pos: p.peek().pos}
	}
	if p.acceptKw("from") {
		for {
			f, err := p.fromItem()
			if err != nil {
				return nil, err
			}
			s.from = append(s.from, f)
			if p.acceptOp(",") {
				continue
			}
			p.acceptKw("inner")
			if p.acceptKw("left") || p.acceptKw("right") || p.acceptKw("full") {
				p.acceptKw("outer")
			}
			cross := p.acceptKw("cross")
			if p.acceptKw("join") {
				f, err := p.fromItem()
				if err != nil {
					return nil, err
				}
				if !cross {
					if err := p.expectKw("on"); err != nil {
						return nil, err
					}
					on, err := p.expr()
					if err != nil {
						return nil, err
					}
					f.on = on
				}
				s.from = append(s.from, f)
				continue
			}
			break
		}
	}
	if p.acceptKw("where") {
		e, err := p.expr()
		if err != nil {
			return nil, err
		}
		s.where = e
	}
	if p.acceptKw("group") {
		if err := p.expectKw("by"); err != nil {
			return nil, err
		}
		for {
			e, err := p.expr()
			if err != nil {
				return nil, err
			}
			s.groupBy = append(s.groupBy, e)
			if !p.acceptOp(",") {
				break
			}
		}
	}
	if p.acceptKw("having") {
		e, err := p.expr()
		if err != nil {
			return nil, err
		}
		s.having = e
	}
	return s, nil
}

func (p *parser) fromItem() (fromItem, *sqlErr) {
	t := p.peek()
	f := fromItem{pos: t.pos}
	switch {
	case p.acceptOp("("):
		q, err := p.query()
		if err != nil {
			return f, err
		}
		if err := p.expectOp(")"); err != nil {
			return f, err
		}
		f.sub = q
	case t.k == tIdent && !reserved[t.s] || t.k == tQIdent:
		p.next()
		f.name = t.s
		if p.acceptOp(".") {
			n := p.next()
			if n.k != tIdent && n.k != tQIdent {
				return f, synErr(n.pos, n.raw)
			}
			f.schema, f.name = f.name, n.s
		}
		if p.op("(") {
			args, err := p.args()
			if err != nil {
				return f, err
			}
			f.fn = &funcNode{name: f.name, args: args, pos: t.pos}
		}
	default:
		return f, p.fail()
	}
	if p.acceptKw("as") {
		a := p.next()
		if a.k != tIdent && a.k != tQIdent {
			return f, synErr(a.pos, a.raw)
		}
		f.alias = a.s
	} else if a := p.peek(); a.k == tQIdent || a.k == tIdent && !reserved[a.s] && a.s != "natural" {
		p.next()
		f.alias = a.s
	}
	if f.sub != nil && f.alias == "" {
		return f, &sqlErr{class: "SyntaxError", msg: "subquery in FROM must have an alias", pos: t.pos, hint: "For example, FROM (SELECT ...) [AS] foo."}
	}
	if p.op("(") && f.alias != "" { // column alias list, e.g. AS t(a, b)
		if _, err := p.args(); err != nil {
			return f, err
		}
	}
	return f, nil
}

func (p *parser) args() ([]node, *sqlErr) {
	if err := p.expectOp("("); err != nil {
		return nil, err
	}
	var out []node
	if p.acceptOp(")") {
		return out, nil
	}
	for {
		e, err := p.expr()
		if err != nil {
			return nil, err
		}
		out = append(out, e)
		if !p.acceptOp(",") {
			break
		}
	}
	return out, p.expectOp(")")
}

func (p *parser) expr() (node, *sqlErr) { return p.or() }

func (p *parser) or() (node, *sqlErr) {
	l, err := p.and()
	for err == nil && p.kw("or") {
		t := p.next()
		var r node
		r, err = p.and()
		l = &binNode{op: "or", l: l, r: r, pos: t.pos}
	}
	return l, err
}

func (p *parser) and() (node, *sqlErr) {
	l, err := p.not()
	for err == nil && p.kw("and") {
		t := p.next()
		var r node
		r, err = p.not()
		l = &binNode{op: "and", l: l, r: r, pos: t.pos}
	}
	return l, err
}

func (p *parser) not() (node, *sqlErr) {
	if p.acceptKw("not") {
		x, err := p.not()
		return &unaryNode{op: "not", x: x}, err
	}
	return p.cmp()
}

func (p *parser) cmp() (node, *sqlErr) {
	l, err := p.add()
	if err != nil {
		return nil, err
	}
	for {
		t := p.peek()
		switch {
		case t.k == tOp && (t.s == "=" || t.s == "<>" || t.s == "!=" || t.s == "<" || t.s == ">" || t.s == "<=" || t.s == ">="):
			p.next()
			r, err := p.add()
			if err != nil {
				return nil, err
			}
			op := t.s
			if op == "!=" {
				op = "<>"
			}
			l = &binNode{op: op, l: l, r: r, pos: t.pos}
		case t.k == tOp && t.s == "~":
			p.next()
			r, err := p.add()
			if err != nil {
				return nil, err
			}
			l = &likeNode{x: l, pat: r, pos: t.pos, ci: false, not: false}
			l.(*likeNode).ci = true // regex match approximated by substring match
		case t.k == tIdent && t.s == "is":
			p.next()
			not := p.acceptKw("not")
			w := p.next()
			if w.k != tIdent || (w.s != "null" && w.s != "true" && w.s != "false") {
				return nil, synErr(w.pos, w.raw)
			}
			l = &isNode{x: l, not: not, what: w.s}
		case t.k == tIdent && (t.s == "not" || t.s == "like" || t.s == "ilike" || t.s == "in" || t.s == "between"):
			not := false
			if t.s == "not" {
				nx := p.toks[p.i+1]
				if nx.k != tIdent || (nx.s != "like" && nx.s != "ilike" && nx.s != "in" && nx.s != "between") {
					return l, nil
				}
				p.next()
				not = true
			}
			kw := p.next()
			switch kw.s {
			case "like", "ilike":
				r, err := p.add()
				if err != nil {
					return nil, err
				}
				l = &likeNode{x: l, pat: r, ci: kw.s == "ilike", not: not, pos: kw.pos}
			case "between":
				lo, err := p.add()
				if err != nil {
					return nil, err
				}
				if err := p.expectKw("and"); err != nil {
					return nil, err
				}
				hi, err := p.add()
				if err != nil {
					return nil, err
				}
				l = &betweenNode{x: l, lo: lo, hi: hi, not: not, pos: kw.pos}
			case "in":
				if err := p.expectOp("("); err != nil {
					return nil, err
				}
				in := &inNode{x: l, not: not, pos: kw.pos}
				if p.kw("select") {
					q, err := p.query()
					if err != nil {
						return nil, err
					}
					in.q = q
				} else {
					for {
						e, err := p.expr()
						if err != nil {
							return nil, err
						}
						in.list = append(in.list, e)
						if !p.acceptOp(",") {
							break
						}
					}
				}
				if err := p.expectOp(")"); err != nil {
					return nil, err
				}
				l = in
			}
		default:
			return l, nil
		}
	}
}

func (p *parser) add() (node, *sqlErr) {
	l, err := p.mul()
	for err == nil && (p.op("+") || p.op("-") || p.op("||")) {
		t := p.next()
		var r node
		r, err = p.mul()
		l = &binNode{op: t.s, l: l, r: r, pos: t.pos}
	}
	return l, err
}

func (p *parser) mul() (node, *sqlErr) {
	l, err := p.unary()
	for err == nil && (p.op("*") || p.op("/") || p.op("%")) {
		t := p.next()
		var r node
		r, err = p.unary()
		l = &binNode{op: t.s, l: l, r: r, pos: t.pos}
	}
	return l, err
}

func (p *parser) unary() (node, *sqlErr) {
	if p.acceptOp("-") {
		x, err := p.unary()
		return &unaryNode{op: "-", x: x}, err
	}
	if p.acceptOp("+") {
		return p.unary()
	}
	x, err := p.primary()
	for err == nil && p.op("::") {
		t := p.next()
		var typ string
		typ, err = p.typeName()
		x = &castNode{x: x, typ: typ, pos: t.pos}
	}
	return x, err
}

func (p *parser) typeName() (string, *sqlErr) {
	t := p.next()
	if t.k != tIdent && t.k != tQIdent {
		return "", synErr(t.pos, t.raw)
	}
	name := t.s
	switch name {
	case "double":
		if p.acceptKw("precision") {
			name = "double precision"
		}
	case "character":
		if p.acceptKw("varying") {
			name = "character varying"
		}
	case "timestamp":
		if p.acceptKw("with") || p.acceptKw("without") {
			p.acceptKw("time")
			p.acceptKw("zone")
		}
	}
	if p.acceptOp("(") {
		for !p.acceptOp(")") {
			if p.peek().k == tEOF {
				return "", p.fail()
			}
			p.next()
		}
	}
	if p.acceptOp("[") {
		if err := p.expectOp("]"); err != nil {
			return "", err
		}
		name += "[]"
	}
	return name, nil
}

func (p *parser) primary() (node, *sqlErr) {
	t := p.peek()
	switch t.k {
	case tNum:
		p.next()
		if strings.ContainsAny(t.s, ".eE") {
			f, err := strconv.ParseFloat(t.s, 64)
			if err != nil {
				return nil, synErr(t.pos, t.raw)
			}
			return &litNode{v: vNumeric(f)}, nil
		}
		n, err := strconv.ParseInt(t.s, 10, 64)
		if err != nil {
			f, _ := strconv.ParseFloat(t.s, 64)
			return &litNode{v: vNumeric(f)}, nil
		}
		if n > 1<<31-1 {
			return &litNode{v: vBig(n)}, nil
		}
		return &litNode{v: vInt64(n)}, nil
	case tStr:
		p.next()
		return &litNode{v: vStr(t.s, "unknown")}, nil
	case tParam:
		return nil, &sqlErr{class: "UndefinedParameter", msg: fmt.Sprintf("there is no parameter %s", t.s), pos: t.pos}
	case tOp:
		if t.s == "(" {
			p.next()
			if p.kw("select") {
				q, err := p.query()
				if err != nil {
					return nil, err
				}
				if err := p.expectOp(")"); err != nil {
					return nil, err
				}
				return &subNode{q: q}, nil
			}
			e, err := p.expr()
			if err != nil {
				return nil, err
			}
			if p.op(",") { // row constructor: compare only its first field
				for p.acceptOp(",") {
					if _, err := p.expr(); err != nil {
						return nil, err
					}
				}
			}
			return e, p.expectOp(")")
		}
		return nil, p.fail()
	case tQIdent:
		p.next()
		return p.colRest(t)
	case tIdent:
		switch t.s {
		case "null":
			p.next()
			return &litNode{v: null}, nil
		case "true", "false":
			p.next()
			return &litNode{v: vBoolean(t.s == "true")}, nil
		case "case":
			return p.caseExpr()
		case "cast":
			p.next()
			if err := p.expectOp("("); err != nil {
				return nil, err
			}
			x, err := p.expr()
			if err != nil {
				return nil, err
			}
			if err := p.expectKw("as"); err != nil {
				return nil, err
			}
			typ, err := p.typeName()
			if err != nil {
				return nil, err
			}
			return &castNode{x: x, typ: typ, pos: t.pos}, p.expectOp(")")
		case "exists":
			p.next()
			if err := p.expectOp("("); err != nil {
				return nil, err
			}
			q, err := p.query()
			if err != nil {
				return nil, err
			}
			return &existsNode{q: q}, p.expectOp(")")
		case "current_user", "session_user", "user", "current_role", "current_catalog", "current_schema", "current_timestamp", "current_date", "localtimestamp":
			p.next()
			if p.op("(") && (t.s == "current_schema") {
				if _, err := p.args(); err != nil {
					return nil, err
				}
			}
			return &funcNode{name: t.s, pos: t.pos}, nil
		case "array":
			return nil, &sqlErr{class: "FeatureNotSupported", msg: "ARRAY constructors are not supported by this connection", pos: t.pos}
		}
		if reserved[t.s] {
			return nil, synErr(t.pos, t.raw)
		}
		p.next()
		if p.op("(") {
			return p.call(t)
		}
		return p.colRest(t)
	}
	return nil, p.fail()
}

func (p *parser) colRest(t token) (node, *sqlErr) {
	if p.acceptOp(".") {
		n := p.next()
		if n.k == tOp && n.s == "*" {
			return nil, synErr(n.pos, "*")
		}
		if n.k != tIdent && n.k != tQIdent {
			return nil, synErr(n.pos, n.raw)
		}
		if p.op("(") { // schema-qualified function, e.g. pg_catalog.version()
			return p.call(n)
		}
		return &colNode{table: t.s, name: n.s, pos: t.pos}, nil
	}
	return &colNode{name: t.s, pos: t.pos}, nil
}

func (p *parser) call(t token) (node, *sqlErr) {
	f := &funcNode{name: t.s, pos: t.pos}
	if err := p.expectOp("("); err != nil {
		return nil, err
	}
	if p.acceptOp("*") {
		f.star = true
		return f, p.expectOp(")")
	}
	if p.acceptOp(")") {
		return f, nil
	}
	f.distinct = p.acceptKw("distinct")
	for {
		e, err := p.expr()
		if err != nil {
			return nil, err
		}
		f.args = append(f.args, e)
		// SUBSTRING(x FROM a FOR b), POSITION(a IN b), TRIM(x FROM y)
		if p.acceptKw("from") || p.acceptKw("in") {
			continue
		}
		if p.acceptKw("for") {
			if len(f.args) == 1 {
				f.args = append(f.args, &litNode{v: vInt64(1)})
			}
			continue
		}
		if p.acceptKw("order") { // string_agg(x, ',' ORDER BY y)
			if err := p.expectKw("by"); err != nil {
				return nil, err
			}
			if _, err := p.expr(); err != nil {
				return nil, err
			}
			p.acceptKw("asc")
			p.acceptKw("desc")
		}
		if !p.acceptOp(",") {
			break
		}
	}
	return f, p.expectOp(")")
}

func (p *parser) caseExpr() (node, *sqlErr) {
	p.next()
	c := &caseNode{}
	if !p.kw("when") {
		x, err := p.expr()
		if err != nil {
			return nil, err
		}
		c.operand = x
	}
	for p.acceptKw("when") {
		cond, err := p.expr()
		if err != nil {
			return nil, err
		}
		if err := p.expectKw("then"); err != nil {
			return nil, err
		}
		res, err := p.expr()
		if err != nil {
			return nil, err
		}
		c.whens = append(c.whens, [2]node{cond, res})
	}
	if len(c.whens) == 0 {
		return nil, p.fail()
	}
	if p.acceptKw("else") {
		e, err := p.expr()
		if err != nil {
			return nil, err
		}
		c.els = e
	}
	return c, p.expectKw("end")
}
