// SPDX-License-Identifier: MIT

package decoy

import (
	"strconv"
	"strings"
	"time"
)

// Reserve one deleted row per eight IDs after the first few seed records.
// Paging skips the gap directly, without scanning earlier pages or retrying.
const seedRows = 16

func (g *gen) gap(res *resource, block int64) int64 {
	return int64(g.seed.sum("gap", res.name, strconv.FormatInt(block, 10))[0] % 8)
}

func (g *gen) rowID(res *resource, i int64) int64 {
	if i < seedRows {
		return i + 1
	}
	block, pos := (i-seedRows)/7, (i-seedRows)%7
	if pos >= g.gap(res, block) {
		pos++
	}
	return seedRows + 1 + 8*block + pos
}

// rowIndex inverts rowID for an id that exists.
func (g *gen) rowIndex(res *resource, n int64) int {
	if n <= seedRows {
		return int(n - 1)
	}
	off := n - seedRows - 1
	block, pos := off/8, off%8
	if pos > g.gap(res, block) {
		pos--
	}
	return int(seedRows + 7*block + pos)
}

// The last four bytes identify generated UUIDs without keeping a lookup table.
func (g *gen) taggedID(res *resource, u string) string {
	prefix := u[:28]
	return prefix + g.seed.hex(8, "uuid", res.name, prefix)
}

// exists reports whether an integer id names a row: ids run up to the last
// of the resource's rows, with the same stable gaps, and 404 beyond.
func (g *gen) exists(res *resource, n int64) bool {
	if n <= 0 || res.size > 0 && n > g.rowID(res, int64(res.size-1)) {
		return false
	}
	if n <= seedRows {
		return true
	}
	offset := n - seedRows - 1
	return offset%8 != g.gap(res, offset/8)
}

// Derive lifecycle fields from one point in time per object, independent of
// the order in which schema properties are visited.
func (c *genCtx) event(name string) time.Time {
	if c.created.IsZero() {
		c.created = c.when()
	}
	var delay time.Duration
	switch strings.ToLower(name) {
	case "paid_at", "confirmed_at":
		delay = time.Minute
	case "processed_at", "started_at":
		delay = 2 * time.Hour
	case "shipped_at", "dispatched_at", "shipped_date":
		delay = 24 * time.Hour
	case "estimated_delivery", "delivery_date", "delivered_at", "completed_at", "ended_at":
		delay = 5 * 24 * time.Hour
	case "updated_at", "modified_at", "last_login_at", "last_seen_at", "last_used_at":
		delay = 6 * 24 * time.Hour
	case "expires_at", "expiry_date", "deleted_at":
		delay = 30 * 24 * time.Hour
	}
	if delay > 0 {
		delay += time.Duration(c.r.Int64N(int64(delay / 8)))
	}
	return c.created.Add(delay)
}
