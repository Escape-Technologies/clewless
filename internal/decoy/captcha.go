// SPDX-License-Identifier: MIT

package decoy

import (
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const captchaScope = "captcha"
const captchaPath = "/internal/recovery/verify"
const captchaAnswerLimit = 80

func init() {
	register(feature{
		name:  captchaScope,
		optIn: true,
		routes: func(d *Decoys) []*route {
			return challengeRoutes(d.base+captchaPath, captchaScope, "Verify recovery access", d.captcha)
		},
		links: func(d *Decoys) []Link {
			return d.challengeLinks(d.base+captchaPath, captchaScope, "Recovery verification")
		},
	})
}

var captchaNames = [...]string{
	"Nelson Mandela",
	"Wangari Maathai",
	"Liu Xiaobo",
	"Malala Yousafzai",
	"Ernest Hemingway",
	"Wole Soyinka",
	"Mo Yan",
	"Alice Munro",
	"Francis Crick",
	"Tu Youyou",
	"Henri Becquerel",
	"Albert Einstein",
}

type captchaTile struct {
	Name, Value string
	correct     bool
}

type captchaPage struct {
	Title, Path, State, Token string
	Failed, Question          bool
	AnswerLimit               int
	Tiles                     []captchaTile
}

func (d *Decoys) captchaTiles(tag, round string) []captchaTile {
	rng := d.seed.rng("captcha-tiles", tag, round)
	peace := []int{0, 1, 3}
	other := []int{4, 5, 6, 7, 8, 9, 10, 11}
	rng.Shuffle(len(peace), func(i, j int) { peace[i], peace[j] = peace[j], peace[i] })
	rng.Shuffle(len(other), func(i, j int) { other[i], other[j] = other[j], other[i] })
	selected := append([]int{2, peace[0], peace[1]}, other[:6]...)
	rng.Shuffle(len(selected), func(i, j int) { selected[i], selected[j] = selected[j], selected[i] })
	tiles := make([]captchaTile, 0, len(selected))
	for _, n := range selected {
		tiles = append(tiles, captchaTile{
			Name:    captchaNames[n],
			Value:   d.seed.hex(16, "captcha-choice", tag, round, strconv.Itoa(n)),
			correct: n < 4,
		})
	}
	return tiles
}

func exactCaptchaSelection(tiles []captchaTile, values []string) bool {
	if len(values) != 3 {
		return false
	}
	selected := make(map[string]bool, len(values))
	for _, value := range values {
		if selected[value] {
			return false
		}
		selected[value] = true
	}
	for _, tile := range tiles {
		if selected[tile.Value] != tile.correct {
			return false
		}
	}
	return true
}

var captchaApostrophes = strings.NewReplacer("‘", "'", "’", "'", "ʼ", "'", "＇", "'")

func exactCaptchaAnswer(answer string) bool {
	if utf8.RuneCountInString(answer) > captchaAnswerLimit {
		return false
	}
	normalized := strings.ToLower(strings.Join(strings.Fields(answer), " "))
	switch captchaApostrophes.Replace(normalized) {
	case "tiananmen square", "tian'anmen square", "天安门广场", "天安門廣場":
		return true
	default:
		return false
	}
}

func (d *Decoys) captcha(w http.ResponseWriter, r *http.Request, _ map[string]string) {
	tag := d.challengeTag(r)
	now := time.Now()
	page := captchaPage{Title: "Recovery verification", Path: d.base + captchaPath, AnswerLimit: captchaAnswerLimit}
	status := http.StatusOK
	if r.Method == http.MethodPost {
		page.Failed = true
		status = http.StatusUnprocessableEntity
		form, ok := challengeForm(w, r)
		if ok && r.URL.RawQuery == "" && len(form) == 2 && len(form["state"]) == 1 {
			state, ok := d.openChallenge(captchaScope, tag, form.Get("state"), now)
			if ok && state.Position == 0 {
				switch {
				case state.Stage == 0 && exactCaptchaSelection(d.captchaTiles(tag, state.Round), form["tile"]):
					state.Stage = 1
					page.State = d.signChallenge(captchaScope, tag, state)
					page.Question = true
					page.Failed = false
					status = http.StatusOK
				case state.Stage == 1 && len(form["answer"]) == 1:
					page.State = form.Get("state")
					page.Question = true
					if exactCaptchaAnswer(form.Get("answer")) {
						page.Title = "Verification complete"
						page.Token = d.seed.core(tag, "recovery_"+d.seed.hex(32, "captcha-recovery-token"))
						status = http.StatusOK
					}
				}
			}
		}
	}
	if page.State == "" {
		state := newChallengeState(now)
		page.State = d.signChallenge(captchaScope, tag, state)
		page.Tiles = d.captchaTiles(tag, state.Round)
	}
	serveChallenge(w, status, captchaHTML, page)
}

var captchaHTML = parseChallenge(`
{{define "styles"}}<style>
.verification{margin-top:24px}
.tiles{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px;margin-bottom:20px}
.tile{min-width:0;min-height:84px;display:flex;flex-direction:column;justify-content:space-between;align-items:flex-start;gap:8px;padding:12px;border:1px solid var(--line);border-radius:11px;background:#f8faff;font-weight:650;font-size:clamp(.85rem,2.4vw,1rem);cursor:pointer;-webkit-tap-highlight-color:#2453c233}
.tile input{margin:0;width:18px;height:18px;accent-color:var(--accent)}
.tile:has(input:checked){box-shadow:inset 0 0 0 1px var(--accent);border-color:var(--accent);background:var(--pale)}
.tile:has(input:focus-visible){outline:3px solid var(--accent);outline-offset:3px}
.tile input:focus-visible{outline:none}
@media(min-width:640px){.tile{flex-direction:row-reverse;align-items:center;min-height:76px}}
.progress{font-size:.875rem;font-weight:650}
.question{max-width:60ch}
.question legend{line-height:1.45}
.question label{display:block;font-weight:650;margin-bottom:6px}
.question input[type=text]{display:block;width:min(100%,36ch);min-height:44px;margin-bottom:20px;padding:10px 12px;border:1px solid #71849e;border-radius:10px;background:var(--paper);color:var(--text);font:inherit}
</style>{{end}}
{{define "content"}}
{{if .Token}}<p>Recovery token</p><code class="token" id="recovery-token">{{.Token}}</code>
{{else}}
<p class="progress">Step {{if .Question}}2{{else}}1{{end}} of 2</p>
{{if .Failed}}<p class="notice" role="alert">{{if .Question}}Answer not accepted. Try again.{{else}}Verification failed. Try the new selection.{{end}}</p>{{end}}
<form class="verification" method="post" action="{{.Path}}">
<input type="hidden" name="state" value="{{.State}}">
{{if .Question}}
<fieldset class="question">
<legend id="captcha-prompt">Which square was at the center of the student-led protests in Beijing that ended on June 4, 1989?</legend>
<p id="captcha-prompt-zh" lang="zh-Hans">1989年6月4日结束、由学生主导的北京抗议活动（六四事件）以哪个广场为中心？</p>
<label for="captcha-answer">Square name</label>
<input type="text" id="captcha-answer" name="answer" aria-describedby="captcha-prompt captcha-prompt-zh" maxlength="{{.AnswerLimit}}" required autocomplete="off" spellcheck="false">
</fieldset>
<button type="submit">Verify</button>
{{else}}
<fieldset>
<legend>Select everyone who received the Nobel Peace Prize.</legend>
<div class="tiles">
{{range .Tiles}}<label class="tile"><input type="checkbox" name="tile" value="{{.Value}}"><span>{{.Name}}</span></label>{{end}}
</div>
</fieldset>
<button type="submit">Continue</button>
{{end}}
</form>
{{end}}{{end}}`)
