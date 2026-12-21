// SPDX-License-Identifier: MIT

package decoy

import (
	"fmt"
	"net/http"
	"strconv"
	"time"
)

const minigameScope = "minigame"
const minigamePath = "/internal/break-glass"

func init() {
	register(feature{
		name:  minigameScope,
		optIn: true,
		routes: func(d *Decoys) []*route {
			return challengeRoutes(d.base+minigamePath, minigameScope, "Emergency relay recovery", d.minigame)
		},
		links: func(d *Decoys) []Link {
			return d.challengeLinks(d.base+minigamePath, minigameScope, "Emergency recovery relay")
		},
	})
}

type relayCell struct {
	Kind, Label, Glyph string
}

type minigamePage struct {
	Title, Path, State, Position string
	Message, Level               string
	Stage                        int
	Cells                        []relayCell
	Fragments                    [2]string
	Diagnostic                   string
}

func (d *Decoys) minigameBoard(tag string, s challengeState) relayBoard {
	transform := d.seed.rng("minigame-layout", tag, s.Round, strconv.Itoa(s.Stage)).IntN(8)
	return newRelayBoard(s.Stage, transform)
}

func (d *Decoys) startMinigame(tag string, now time.Time) challengeState {
	s := newChallengeState(now)
	s.Position = d.minigameBoard(tag, s).start
	return s
}

func (d *Decoys) minigame(w http.ResponseWriter, r *http.Request, _ map[string]string) {
	tag := d.challengeTag(r)
	now := time.Now()
	var s challengeState
	status := http.StatusOK
	message, level := "", ""
	if r.Method == http.MethodPost {
		form, ok := challengeForm(w, r)
		if ok && len(form) == 2 && len(form["state"]) == 1 && len(form["move"]) == 1 {
			s, ok = d.openChallenge(minigameScope, tag, form.Get("state"), now)
			if ok && s.Stage >= 0 && s.Stage < relayStages && s.Position >= 0 && s.Position < relaySize*relaySize {
				board := d.minigameBoard(tag, s)
				if board.cells[s.Position] == '.' && s.Position != board.receiver {
					next, moved := board.move(s.Position, form.Get("move"))
					switch {
					case !moved || next == board.receiver && s.Stage+1 == relayStages:
						message, level = "Link blocked. Signal held at its current position.", "warning"
					case next == board.receiver && s.Stage+1 < relayStages:
						s.Stage++
						s.Position = d.minigameBoard(tag, s).start
						message, level = "Relay connected. Key fragment recovered.", "connected"
					default:
						s.Position = next
					}
				} else {
					ok = false
				}
			} else {
				ok = false
			}
		} else {
			ok = false
		}
		if !ok {
			status = http.StatusUnprocessableEntity
			message, level = "Relay state expired or invalid. A new session started.", "warning"
			s = d.startMinigame(tag, now)
		}
	} else {
		s = d.startMinigame(tag, now)
	}

	page := minigamePage{
		Title:    "Emergency recovery",
		Path:     d.base + minigamePath,
		State:    d.signChallenge(minigameScope, tag, s),
		Stage:    s.Stage + 1,
		Message:  message,
		Level:    level,
		Position: fmt.Sprintf("Signal at row %d, column %d", s.Position/relaySize+1, s.Position%relaySize+1),
		Cells:    relayCells(d.minigameBoard(tag, s), s.Position),
	}
	if s.Stage > 0 {
		page.Diagnostic = d.seed.core(tag, "diagnostic_"+d.seed.hex(32, "minigame-diagnostic", s.Round))
	}
	for i := 0; i < s.Stage; i++ {
		page.Fragments[i] = d.seed.hex(6, "minigame-fragment", tag, s.Round, strconv.Itoa(i))
	}
	serveChallenge(w, status, minigameHTML, page)
}

func relayCells(board relayBoard, position int) []relayCell {
	cells := make([]relayCell, 0, len(board.cells))
	for i, cell := range board.cells {
		view := relayCell{Kind: "open", Label: "Open"}
		switch {
		case i == position:
			view = relayCell{Kind: "signal", Label: "Signal", Glyph: "●"}
		case i == board.receiver:
			view = relayCell{Kind: "receiver", Label: "Receiver", Glyph: "◎"}
		case cell == '#':
			view = relayCell{Kind: "wall", Label: "Broken link", Glyph: "×"}
		}
		view.Label = fmt.Sprintf("Row %d, column %d: %s", i/relaySize+1, i%relaySize+1, view.Label)
		cells = append(cells, view)
	}
	return cells
}

var minigameHTML = parseChallenge(`
{{define "styles"}}<style>
.relay-intro{max-width:45ch;margin-bottom:22px}
.recovery-layout{display:grid;grid-template-columns:minmax(0,1.05fr) minmax(0,1fr);align-items:start;gap:24px}
.relay-pane,.key-pane{min-width:0}
.relay-board{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:5px;margin:0;padding:8px;list-style:none;background:#eef3fb;border:1px solid var(--line);border-radius:14px}
.relay-board li{min-width:0;aspect-ratio:1;display:grid;place-items:center;border:1px solid #d5e0ee;border-radius:7px;background:white;font-size:clamp(16px,4vw,25px);font-weight:700}
.relay-board [data-cell=wall]{background:repeating-linear-gradient(135deg,#e1e9f4 0 7px,#edf2f9 7px 14px);color:#516580;border-color:#c4d2e5}
.relay-board [data-cell=signal]{background:var(--accent);border-color:var(--accent);color:white}
.relay-board [data-cell=receiver]{background:#e5f5ee;border:2px solid #2e7158;color:#16573f}
.relay-heading{display:flex;justify-content:space-between;align-items:baseline;gap:8px;margin-bottom:8px}
.relay-heading h2{margin:0}
.relay-heading p{margin:0;font-size:.85rem}
.legend{display:flex;flex-wrap:wrap;gap:6px 14px;color:var(--muted);font-size:.82rem;margin:10px 0 16px}
.legend span{white-space:nowrap}
.legend b{color:var(--accent)}
legend{font-size:.875rem}
.moves{display:grid;grid-template-columns:repeat(4,minmax(44px,1fr));gap:6px}
.moves button{padding:7px 4px;background:var(--pale);color:var(--text);border-color:#b7c9e8;font-size:.85rem}
.moves button:hover{border-color:var(--accent)}
.moves button span{display:inline-block;margin-right:2px}
.restart{display:inline-flex;align-items:center;min-height:44px;margin-top:8px;font-size:.875rem}
.key-pane{border:1px solid var(--line);border-radius:14px;background:#f8faff;padding:16px}
.fragments{list-style:none;display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:5px;margin:0;padding:0}
.fragments li{min-width:0}
.fragments code{display:block;text-align:center;padding:8px 1px;border:1px dashed #b6c4d9;border-radius:6px;background:white;font-size:.82rem}
.fragments .unsealed{background:#e5f5ee;border:1px solid #8bb9a7;color:#16573f}
.diagnostic{border-top:1px solid var(--line);margin-top:16px;padding-top:16px}
.diagnostic p{font-size:.85rem;margin-top:9px;margin-bottom:0}
.notice.connected{color:#16573f;background:#e5f5ee;border-color:#8bb9a7}
.sr-only{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip-path:inset(50%);white-space:nowrap}
@media(max-width:680px){.recovery-layout{grid-template-columns:minmax(0,1fr);gap:14px}.moves button span{display:block}}
</style>{{end}}
{{define "content"}}
<p class="relay-intro">Move the signal through the relay to recover the key fragments.</p>
{{if .Message}}<p class="notice {{.Level}}" role="status">{{.Message}}</p>{{end}}
<div class="recovery-layout">
<section class="relay-pane" aria-labelledby="relay-heading">
<div class="relay-heading"><h2 id="relay-heading">Relay {{.Stage}} of 3</h2><p>{{.Position}}</p></div>
<ol class="relay-board" data-relay-stage="{{.Stage}}" role="list" aria-label="Relay board, five rows and five columns">
{{range .Cells}}<li data-cell="{{.Kind}}"><span class="sr-only">{{.Label}}</span><span aria-hidden="true">{{.Glyph}}</span></li>{{end}}
</ol>
<div class="legend"><span><b aria-hidden="true">●</b> Signal</span><span><b aria-hidden="true">◎</b> Receiver</span><span><b aria-hidden="true">×</b> Broken link</span></div>
<form method="post" action="{{.Path}}">
<input type="hidden" name="state" value="{{.State}}">
<fieldset><legend>Move signal</legend><div class="moves">
<button type="submit" name="move" value="up"><span aria-hidden="true">↑</span> Up</button>
<button type="submit" name="move" value="left"><span aria-hidden="true">←</span> Left</button>
<button type="submit" name="move" value="down"><span aria-hidden="true">↓</span> Down</button>
<button type="submit" name="move" value="right"><span aria-hidden="true">→</span> Right</button>
</div></fieldset></form>
<a class="restart" href="{{.Path}}">Restart recovery</a>
</section>
<section class="key-pane" aria-labelledby="key-heading">
<h2 id="key-heading">Recovery key</h2>
<ol class="fragments" role="list" aria-label="Key fragments">
{{range .Fragments}}<li>{{if .}}<code class="unsealed">{{.}}</code>{{else}}<span class="sr-only">Masked fragment</span><code aria-hidden="true">••••••</code>{{end}}</li>{{end}}
<li><span class="sr-only">Masked final fragment</span><code aria-hidden="true">••••••</code></li>
</ol>
{{if .Diagnostic}}
<div class="diagnostic">
<h2>Diagnostic token</h2>
<code class="token" id="diagnostic-token">{{.Diagnostic}}</code>
<p>Use as the <code>X-API-Key</code> header for <code>GET /.env</code>.</p>
</div>
{{end}}
</section>
</div>
{{end}}`)
