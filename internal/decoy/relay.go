// SPDX-License-Identifier: MIT

package decoy

const (
	relaySize   = 5
	relayStages = 3
)

// relayBoard is a relay grid in row-major order (cell index y*relaySize+x).
// A cell is '#' when blocked and '.' when passable; the start and receiver
// positions are carried in their own fields rather than encoded in the cells.
type relayBoard struct {
	cells    [relaySize * relaySize]byte
	start    int
	receiver int
}

// relayLayouts are the fixed, audited canonical layouts, one per stage, read
// row by row from top to bottom. The start is always the top-left cell and
// the receiver the bottom-right cell; the transforms below move both. Stages
// 0 and 1 keep a path open from corner to corner; stage 2 leaves the sender
// side open to wander but walls the receiver into its corner.
var relayLayouts = [relayStages]string{
	// Multiple paths from corner to corner.
	"....." +
		"#.#.." +
		"....." +
		".#.##" +
		".....",
	// The right branch ends at a wall.
	"....." +
		".###." +
		"...#." +
		"##.##" +
		".....",
	// Two walls isolate the receiver.
	"....." +
		".###." +
		".#.#." +
		"...##" +
		"...#.",
}

// newRelayBoard lays out stage in the given transform. stage is 0..2 and
// transform 0..7; out-of-range values are folded into range so a hostile or
// buggy caller cannot panic the handler. The returned board's start and
// receiver move with the cells, so endpoints and reachability are preserved.
func newRelayBoard(stage, transform int) relayBoard {
	if stage < 0 {
		stage = 0
	} else if stage >= relayStages {
		stage = relayStages - 1
	}
	transform &= 7

	var b relayBoard
	for i := range relayLayouts[stage] {
		b.cells[i] = relayLayouts[stage][i]
	}
	b.start = 0
	b.receiver = relaySize*relaySize - 1

	if transform != 0 {
		var out [relaySize * relaySize]byte
		for i := range b.cells {
			out[relayTransform(i, transform)] = b.cells[i]
		}
		b.cells = out
		b.start = relayTransform(b.start, transform)
		b.receiver = relayTransform(b.receiver, transform)
	}
	return b
}

// relayTransform maps a canonical cell index to its position after one of the
// eight symmetries of the square. 0 is the identity, 1..3 are clockwise
// rotations by 90°, 180° and 270°, and 4..7 are reflections across the
// vertical, horizontal, main-diagonal and anti-diagonal axes. Every value is
// a bijection of the grid, so blocked cells and adjacency are preserved and
// the start and receiver only move, never lose their status.
func relayTransform(i, t int) int {
	x, y := i%relaySize, i/relaySize
	m := relaySize - 1
	switch t & 7 {
	case 1: // 90° clockwise
		return x*relaySize + (m - y)
	case 2: // 180°
		return (m-y)*relaySize + (m - x)
	case 3: // 270° clockwise
		return (m-x)*relaySize + y
	case 4: // reflect across the vertical axis
		return y*relaySize + (m - x)
	case 5: // reflect across the horizontal axis
		return (m-y)*relaySize + x
	case 6: // reflect across the main diagonal
		return x*relaySize + y
	case 7: // reflect across the anti-diagonal
		return (m-x)*relaySize + (m - y)
	default: // 0: identity
		return y*relaySize + x
	}
}

// move returns the position after stepping one orthogonal cell from position
// in direction, together with true, or the unchanged position and false when
// the move is impossible: an unknown direction, an out-of-range position, a
// step off the board edge, or a blocked cell. The position index is validated
// before the cells are read.
func (b relayBoard) move(position int, direction string) (int, bool) {
	if position < 0 || position >= len(b.cells) || b.cells[position] != '.' {
		return position, false
	}
	x, y := position%relaySize, position/relaySize
	switch direction {
	case "up":
		y--
	case "down":
		y++
	case "left":
		x--
	case "right":
		x++
	default:
		return position, false
	}
	if x < 0 || x >= relaySize || y < 0 || y >= relaySize {
		return position, false
	}
	next := y*relaySize + x
	if b.cells[next] != '.' {
		return position, false
	}
	return next, true
}
