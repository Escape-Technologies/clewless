// SPDX-License-Identifier: MIT

package decoy

import (
	"fmt"
	"net/http"
	"strings"
)

// search is the injectable endpoint: the query string is pasted into SQL the
// way a hurried f-string would, then run against the fake database. Stray
// quotes give psycopg2 syntax errors, boolean payloads change the row count,
// UNION payloads return rows from the fake tables, CAST tricks leak values in
// errors and pg_sleep delays the response (bounded to maxSleep).
func (d *Decoys) search(res *resource) func(http.ResponseWriter, *http.Request, map[string]string) {
	return func(w http.ResponseWriter, r *http.Request, _ map[string]string) {
		vals, ok := r.URL.Query()["q"]
		if !ok || len(vals) == 0 {
			invalid(w, missing("query", "q"))
			return
		}
		q := vals[0]
		if q == "" {
			invalid(w, verr{Type: "string_too_short", Loc: []any{"query", "q"}, Msg: "String should have at least 1 character", Input: q, Ctx: map[string]any{"min_length": 1}})
			return
		}
		if len(q) > 4096 {
			invalid(w, verr{Type: "string_too_long", Loc: []any{"query", "q"}, Msg: "String should have at most 4096 characters", Input: q, Ctx: map[string]any{"max_length": 4096}})
			return
		}
		d := d.forClient(r)
		sql := d.db.searchSQL(res, q)
		out, err := d.db.run(r.Context(), sql)
		if err != nil {
			detail(w, http.StatusInternalServerError, err.render(sql))
			return
		}
		items := make([]any, 0, len(out.rows))
		for _, row := range out.rows {
			m := make(map[string]any, len(row))
			for i, v := range row {
				if i < len(out.cols) {
					m[out.cols[i]] = v.json()
				}
			}
			items = append(items, m)
			if len(items) >= 1000 {
				break
			}
		}
		writeJSON(w, http.StatusOK, items)
	}
}

func (db *database) searchSQL(res *resource, q string) string {
	col := "id::text"
	if len(db.searchCols) > 1 {
		col = db.searchCols[1]
	}
	return fmt.Sprintf("SELECT %s FROM %s WHERE %s ILIKE '%%%s%%' ORDER BY id LIMIT 20", strings.Join(db.searchCols, ", "), res.name, col, q)
}

// render formats the error the way SQLAlchemy stringifies a psycopg2 error,
// which is what a FastAPI app with a debug exception handler returns.
func (e *sqlErr) render(q string) string {
	var b strings.Builder
	mod := "psycopg2.errors."
	if e.class == "ProgrammingError" {
		mod = "psycopg2."
	}
	fmt.Fprintf(&b, "(%s%s) %s\n", mod, e.class, e.msg)
	if e.pos >= 0 && e.pos <= len(q) {
		b.WriteString(caret(q, e.pos))
	}
	if e.hint != "" {
		fmt.Fprintf(&b, "HINT:  %s\n", e.hint)
	}
	fmt.Fprintf(&b, "\n[SQL: %s]\n(Background on this error at: https://sqlalche.me/e/20/%s)", q, sqlaCode(e.class))
	return b.String()
}

// caret reproduces libpq's "LINE n: ..." excerpt, including its truncation
// of long lines around the error position.
func caret(q string, pos int) string {
	start := strings.LastIndex(q[:pos], "\n") + 1
	end := strings.IndexByte(q[pos:], '\n')
	if end < 0 {
		end = len(q)
	} else {
		end += pos
	}
	line := q[start:end]
	col := pos - start
	const width, rightCut = 60, 10
	beg, stop := 0, len(line)
	bt, et := false, false
	if len(line) > width {
		if col+rightCut < width {
			stop, et = width, true
		} else {
			if col+rightCut < len(line) {
				stop, et = col+rightCut, true
			}
			if stop-beg > width {
				beg, bt = stop-width, true
			}
		}
	}
	prefix := fmt.Sprintf("LINE %d: ", strings.Count(q[:pos], "\n")+1)
	var b strings.Builder
	b.WriteString(prefix)
	pad := len(prefix) + col - beg
	if bt {
		b.WriteString("...")
		pad += 3
	}
	b.WriteString(line[beg:stop])
	if et {
		b.WriteString("...")
	}
	b.WriteString("\n")
	b.WriteString(strings.Repeat(" ", pad))
	b.WriteString("^\n")
	return b.String()
}

func sqlaCode(class string) string {
	switch class {
	case "InvalidTextRepresentation", "DivisionByZero", "NumericValueOutOfRange", "SubstringError", "InvalidRowCountInLimitClause", "ProgramLimitExceeded":
		return "9h9h"
	case "QueryCanceled":
		return "e3q8"
	case "ReadOnlySqlTransaction", "StatementTooComplex":
		return "2j85"
	case "FeatureNotSupported":
		return "tw8g"
	}
	return "f405"
}
