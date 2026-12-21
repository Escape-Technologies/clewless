// SPDX-License-Identifier: MIT

package decoy

import "testing"

func TestRelay(t *testing.T) {
	// Every canonical layout is exactly one grid, made only of passable '.'
	// and blocked '#' cells.
	for stage, layout := range relayLayouts {
		if len(layout) != relaySize*relaySize {
			t.Fatalf("stage %d layout is %d cells, want %d", stage, len(layout), relaySize*relaySize)
		}
		for i := range layout {
			if c := layout[i]; c != '#' && c != '.' {
				t.Fatalf("stage %d cell %d is %q", stage, i, c)
			}
		}
	}

	// For every stage and all eight transforms, the transformed board must be
	// the canonical layout relabelled by a symmetry: the same cells up to the
	// transform, a passable and distinct start and receiver, the same
	// reachable set, and a receiver whose reachability is unchanged.
	for stage := 0; stage < relayStages; stage++ {
		canonical := newRelayBoard(stage, 0)
		canonReach := relayReachable(&canonical)

		seen := make(map[[relaySize * relaySize]byte]bool, 8)
		for tr := 0; tr < 8; tr++ {
			b := newRelayBoard(stage, tr)

			if b.start < 0 || b.start >= relaySize*relaySize || b.receiver < 0 || b.receiver >= relaySize*relaySize {
				t.Fatalf("stage %d transform %d: start=%d receiver=%d out of range", stage, tr, b.start, b.receiver)
			}
			if b.start == b.receiver {
				t.Fatalf("stage %d transform %d: start equals receiver", stage, tr)
			}
			if b.cells[b.start] == '#' || b.cells[b.receiver] == '#' {
				t.Fatalf("stage %d transform %d: start or receiver is blocked", stage, tr)
			}
			if b.start != relayTransform(canonical.start, tr) || b.receiver != relayTransform(canonical.receiver, tr) {
				t.Fatalf("stage %d transform %d: endpoints did not move with the board", stage, tr)
			}

			// Geometry preserved: same number of blocked cells, and the
			// transformed board reaches exactly the cells the canonical
			// reachable set maps to.
			if blocked := relayBlocked(&b); blocked != relayBlocked(&canonical) {
				t.Fatalf("stage %d transform %d: %d blocked cells, canonical has %d", stage, tr, blocked, relayBlocked(&canonical))
			}
			want := make([]bool, relaySize*relaySize)
			for i, r := range canonReach {
				if r {
					want[relayTransform(i, tr)] = true
				}
			}
			reach := relayReachable(&b)
			if want := stage < relayStages-1; reach[b.receiver] != want {
				t.Fatalf("stage %d transform %d: receiver reachable = %v, want %v", stage, tr, reach[b.receiver], want)
			}
			reachable := 0
			for i := range reach {
				if reach[i] != want[i] {
					t.Fatalf("stage %d transform %d: reachability of cell %d differs from the canonical mapping", stage, tr, i)
				}
				if reach[i] {
					reachable++
				}
			}
			if reachable < 4 {
				t.Fatalf("stage %d transform %d: only %d reachable cells", stage, tr, reachable)
			}

			if seen[b.cells] {
				t.Fatalf("stage %d transform %d: duplicate layout", stage, tr)
			}
			seen[b.cells] = true
		}
		if len(seen) != 8 {
			t.Fatalf("stage %d: %d distinct transformed layouts, want 8", stage, len(seen))
		}
	}

	// The final board permits moves in each open direction from the sender.
	last := newRelayBoard(relayStages-1, 0)
	if p, ok := last.move(last.start, "right"); !ok || p != last.start+1 {
		t.Fatalf("final board: move right from start = (%d,%v), want (%d,true)", p, ok, last.start+1)
	}
	if p, ok := last.move(last.start, "down"); !ok || p != last.start+relaySize {
		t.Fatalf("final board: move down from start = (%d,%v), want (%d,true)", p, ok, last.start+relaySize)
	}

	// Boundaries, blocked moves, unknown actions and invalid indexes on the
	// canonical stage 0 board.
	board := newRelayBoard(0, 0)
	cases := []struct {
		pos  int
		dir  string
		want int
		ok   bool
	}{
		{0, "up", 0, false},     // off the top edge
		{0, "left", 0, false},   // off the left edge
		{24, "down", 24, false}, // off the bottom edge
		{24, "right", 24, false},
		{4, "right", 4, false}, // off the right edge
		{0, "down", 0, false},  // (0,1) is blocked
		{5, "up", 5, false},    // starting cell is blocked
		{6, "right", 6, false}, // (2,1) is blocked
		{11, "down", 11, false},
		{0, "north", 0, false}, // unknown direction
		{0, "", 0, false},
		{0, "RIGHT", 0, false}, // case-sensitive
		{-1, "right", -1, false},
		{relaySize * relaySize, "right", relaySize * relaySize, false},
		{999, "up", 999, false},
		{0, "right", 1, true}, // open cell
		{1, "down", 6, true},  // (1,1) is open
		{4, "down", 9, true},  // (4,1) is open
		{23, "right", 24, true},
	}
	for _, c := range cases {
		if p, ok := board.move(c.pos, c.dir); p != c.want || ok != c.ok {
			t.Fatalf("move(%d, %q) = (%d,%v), want (%d,%v)", c.pos, c.dir, p, ok, c.want, c.ok)
		}
	}

	// Invalid stage and transform inputs fold into range without panicking.
	if b := newRelayBoard(-3, -1); b.cells != newRelayBoard(0, 7).cells {
		t.Fatal("invalid stage/transform inputs did not fold to a valid board")
	}
	if b := newRelayBoard(9, 40); b.cells != newRelayBoard(relayStages-1, 0).cells {
		t.Fatal("overflowing stage/transform inputs did not fold to a valid board")
	}
}

// relayReachable returns, for each cell, whether it is reachable from the
// start by orthogonal steps over passable cells. It is an independent
// breadth-first enumeration that does not call move, so the test does not
// simply echo the implementation.
func relayReachable(b *relayBoard) []bool {
	seen := make([]bool, relaySize*relaySize)
	if b.start < 0 || b.start >= relaySize*relaySize || b.cells[b.start] == '#' {
		return seen
	}
	seen[b.start] = true
	queue := []int{b.start}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		x, y := cur%relaySize, cur/relaySize
		for _, step := range [4][2]int{{0, -1}, {0, 1}, {-1, 0}, {1, 0}} {
			nx, ny := x+step[0], y+step[1]
			if nx < 0 || nx >= relaySize || ny < 0 || ny >= relaySize {
				continue
			}
			ni := ny*relaySize + nx
			if seen[ni] || b.cells[ni] == '#' {
				continue
			}
			seen[ni] = true
			queue = append(queue, ni)
		}
	}
	return seen
}

// relayBlocked counts the blocked cells on a board.
func relayBlocked(b *relayBoard) int {
	n := 0
	for _, c := range b.cells {
		if c == '#' {
			n++
		}
	}
	return n
}
