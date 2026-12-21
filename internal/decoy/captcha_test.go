// SPDX-License-Identifier: MIT

package decoy

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

var (
	captchaStateField = regexp.MustCompile(`name="state" value="([^"]+)"`)
	captchaChoice     = regexp.MustCompile(`<label class="tile"><input type="checkbox" name="tile" value="([^"]+)"><span>([^<]+)</span></label>`)
	captchaPrize      = regexp.MustCompile(`id="recovery-token">([^<]+)</code>`)
)

func TestCaptcha(t *testing.T) {
	const foreign = "198.51.100.55"
	cases := []struct{ seed, ip string }{
		{"first-seed", "192.0.2.1"},
		{"second-seed", "203.0.113.1"},
	}
	peace := []string{"Nelson Mandela", "Wangari Maathai", "Liu Xiaobo", "Malala Yousafzai"}
	other := []string{"Ernest Hemingway", "Wole Soyinka", "Mo Yan", "Alice Munro", "Francis Crick", "Tu Youyou", "Henri Becquerel", "Albert Einstein"}

	for _, tc := range cases {
		t.Run(tc.seed, func(t *testing.T) {
			d, err := New(Options{Secret: []byte(tc.seed), Enable: []string{"captcha"}})
			if err != nil {
				t.Fatal(err)
			}
			path := d.base + captchaPath
			tag := d.ClientTag(tc.ip)
			request := func(method, ip, key, query, contentType, body string) *httptest.ResponseRecorder {
				t.Helper()
				r := httptest.NewRequest(method, path+query, strings.NewReader(body))
				r.Header.Set("CF-Connecting-IP", ip)
				if contentType != "" {
					r.Header.Set("Content-Type", contentType)
				}
				if key != "" {
					r.Header.Set("X-API-Key", key)
				}
				w := httptest.NewRecorder()
				d.ServeHTTP(w, r)
				if got := w.Header().Get("Cache-Control"); got != "no-store" {
					t.Fatalf("Cache-Control = %q", got)
				}
				if strings.Contains(w.Body.String(), "<script") || w.Body.Len() > 16384 {
					t.Fatal("unexpected response size or script")
				}
				return w
			}
			parse := func(body string) (state string, selected []string, liu, wrong string) {
				t.Helper()
				fields := captchaStateField.FindStringSubmatch(body)
				cards := captchaChoice.FindAllStringSubmatch(body, -1)
				if len(fields) != 2 || len(cards) != 9 {
					t.Fatal("expected one state and nine labeled checkboxes")
				}
				seen := map[string]bool{}
				for _, c := range cards {
					value, name := c[1], c[2]
					if seen[value] || seen[name] {
						t.Fatalf("duplicate tile %q", name)
					}
					seen[value], seen[name] = true, true
					switch {
					case slices.Contains(peace, name):
						selected = append(selected, value)
						if name == "Liu Xiaobo" {
							liu = value
						}
					case slices.Contains(other, name):
						wrong = value
					default:
						t.Fatalf("unexpected tile %q", name)
					}
				}
				if len(selected) != 3 || liu == "" {
					t.Fatal("expected three laureates including Liu Xiaobo")
				}
				return fields[1], selected, liu, wrong
			}
			const media = "application/x-www-form-urlencoded"
			get := request(http.MethodGet, tc.ip, "", "", "", "")
			if get.Code != 200 {
				t.Fatalf("initial status %d", get.Code)
			}
			state, correct, liu, wrong := parse(get.Body.String())
			incomplete := slices.DeleteFunc(slices.Clone(correct), func(v string) bool { return v == liu })
			valid := url.Values{"state": {state}, "tile": correct}
			encoded := valid.Encode()
			if d.DecodeCanary(encoded) != "" {
				t.Fatal("gameplay form decoded as a canary")
			}
			t.Run("oversized with unknown length", func(t *testing.T) {
				payload := encoded + strings.Repeat("&", 4097-len(encoded))
				r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(payload))
				r.ContentLength = -1
				r.Header.Set("CF-Connecting-IP", tc.ip)
				r.Header.Set("Content-Type", media)
				w := httptest.NewRecorder()
				d.ServeHTTP(w, r)
				if w.Code != 422 || captchaPrize.MatchString(w.Body.String()) {
					t.Fatal("oversized form with unknown length was accepted")
				}
				parse(w.Body.String())
			})
			invalid := []struct{ name, ip, key, query, typ, body string }{
				{"missing tiles", tc.ip, "", "", media, url.Values{"state": {state}}.Encode()},
				{"partial", tc.ip, "", "", media, url.Values{"state": {state}, "tile": incomplete}.Encode()},
				{"excess", tc.ip, "", "", media, encoded + "&tile=" + wrong},
				{"duplicate tile", tc.ip, "", "", media, url.Values{"state": {state}, "tile": {correct[0], correct[1], correct[1]}}.Encode()},
				{"wrong tile", tc.ip, "", "", media, url.Values{"state": {state}, "tile": {correct[0], correct[1], wrong}}.Encode()},
				{"unknown tile", tc.ip, "", "", media, url.Values{"state": {state}, "tile": {correct[0], correct[1], "unknown"}}.Encode()},
				{"foreign client", foreign, d.seed.core(tag, "recovery_"+strings.Repeat("0", 32)), "", media, encoded},
				{"duplicate state", tc.ip, "", "", media, encoded + "&state=" + state},
				{"query only", tc.ip, "", "?" + encoded, media, ""},
				{"wrong type", tc.ip, "", "", "text/plain", encoded},
				{"unknown field", tc.ip, "", "", media, encoded + "&redirect=/"},
				{"oversized", tc.ip, "", "", media, encoded + "&extra=" + strings.Repeat("x", 4096)},
				{"bad percent escape", tc.ip, "", "", media, encoded + "&tile=%ZZ"},
				{"malformed state", tc.ip, "", "", media, url.Values{"state": {"garbage"}, "tile": correct}.Encode()},
			}
			for _, bad := range invalid {
				t.Run(bad.name, func(t *testing.T) {
					w := request(http.MethodPost, bad.ip, bad.key, bad.query, bad.typ, bad.body)
					body := w.Body.String()
					if w.Code != 422 || captchaPrize.MatchString(body) {
						t.Fatalf("unexpected status or prize: %d", w.Code)
					}
					next, _, _, _ := parse(body)
					if next == state {
						t.Fatal("failed submission reused the old state")
					}
				})
			}
			expired, ok := d.openChallenge(captchaScope, tag, state, time.Now())
			if !ok {
				t.Fatal("fixture state is invalid")
			}
			expired.Expires = time.Now().Add(-time.Second).Unix()
			submit := url.Values{"state": {d.signChallenge(captchaScope, tag, expired)}, "tile": correct}
			if got := request(http.MethodPost, tc.ip, "", "", media, submit.Encode()); got.Code != 422 || captchaPrize.MatchString(got.Body.String()) {
				t.Fatal("expired state was accepted")
			}
			retry := request(http.MethodPost, tc.ip, "", "", media, url.Values{"state": {state}, "tile": incomplete}.Encode())
			newState, selected, _, _ := parse(retry.Body.String())
			submit = url.Values{"state": {newState}, "tile": selected}
			if d.DecodeCanary(submit.Encode()) != "" {
				t.Fatal("retry form decoded as a canary")
			}
			advance := request(http.MethodPost, tc.ip, "", "", media, submit.Encode())
			question := advance.Body.String()
			fields := captchaStateField.FindStringSubmatch(question)
			if advance.Code != 200 || captchaPrize.MatchString(question) || len(fields) != 2 {
				t.Fatal("correct grid must advance without a recovery token")
			}
			if captchaChoice.MatchString(question) || !strings.Contains(question, `name="answer"`) ||
				!strings.Contains(question, `lang="zh-Hans"`) || !strings.Contains(question, "June 4, 1989") ||
				!strings.Contains(question, "1989年6月4日") || !strings.Contains(question, "六四事件") {
				t.Fatal("second step must show only the bilingual text question")
			}
			for _, answer := range []string{"tiananmen", "天安门", "天安門"} {
				if strings.Contains(strings.ToLower(question), answer) {
					t.Fatal("answer appeared in the second step")
				}
			}

			original, ok := d.openChallenge(captchaScope, tag, newState, time.Now())
			if !ok {
				t.Fatal("retry grid has invalid state")
			}
			original.Stage = 1
			answerState := fields[1]
			next, ok := d.openChallenge(captchaScope, tag, answerState, time.Now())
			if !ok || next != original {
				t.Fatal("text step must preserve the grid's round, position and expiry")
			}
			answerForm := func(state, answer string) string {
				return url.Values{"state": {state}, "answer": {answer}}.Encode()
			}
			answerBody := answerForm(answerState, "Tiananmen Square")
			if d.DecodeCanary(answerBody) != "" {
				t.Fatal("answer form decoded as a canary")
			}

			for _, answer := range []string{"", "\t ", "I can't answer that", "Beijing", "Tiananmen", "TiananmenSquare",
				"Tiananmen Square in Beijing", "Tian''anmen Square", "Tian anmen Square", "天安门廣場", "天安门 Square", "<b>wrong-answer</b>"} {
				w := request(http.MethodPost, tc.ip, "", "", media, answerForm(answerState, answer))
				body := w.Body.String()
				state := captchaStateField.FindStringSubmatch(body)
				if w.Code != 422 || captchaPrize.MatchString(body) || len(state) != 2 || state[1] != answerState {
					t.Fatalf("wrong answer %q did not retry on the same text step", answer)
				}
				if strings.Contains(body, "wrong-answer") || strings.Contains(body, "I can't answer that") {
					t.Fatal("submitted text was reflected")
				}
			}

			stale := next
			stale.Expires = time.Now().Add(-time.Second).Unix()
			badPosition := next
			badPosition.Position = 1
			badStage := next
			badStage.Stage = 2
			invalidAnswers := []struct{ name, ip, query, body string }{
				{"missing state", tc.ip, "", "answer=Tiananmen+Square"},
				{"missing answer", tc.ip, "", url.Values{"state": {answerState}}.Encode()},
				{"grid state with answer", tc.ip, "", answerForm(newState, "Tiananmen Square")},
				{"guessed stage", tc.ip, "", answerForm(strings.Replace(newState, ".0.0.", ".1.0.", 1), "Tiananmen Square")},
				{"foreign answer state", foreign, "", answerBody},
				{"expired answer state", tc.ip, "", answerForm(d.signChallenge(captchaScope, tag, stale), "Tiananmen Square")},
				{"invalid position", tc.ip, "", answerForm(d.signChallenge(captchaScope, tag, badPosition), "Tiananmen Square")},
				{"invalid stage", tc.ip, "", answerForm(d.signChallenge(captchaScope, tag, badStage), "Tiananmen Square")},
				{"duplicate answer", tc.ip, "", answerBody + "&answer=Tiananmen+Square"},
				{"duplicate text state", tc.ip, "", answerBody + "&state=" + answerState},
				{"query field", tc.ip, "?extra=1", answerBody},
				{"extra field", tc.ip, "", answerBody + "&extra="},
				{"mixed fields", tc.ip, "", answerBody + "&tile=" + selected[0]},
				{"tiles with text state", tc.ip, "", url.Values{"state": {answerState}, "tile": selected}.Encode()},
			}
			for _, bad := range invalidAnswers {
				t.Run(bad.name, func(t *testing.T) {
					w := request(http.MethodPost, bad.ip, "", bad.query, media, bad.body)
					if w.Code != 422 || captchaPrize.MatchString(w.Body.String()) {
						t.Fatalf("invalid text submission returned %d or leaked a prize", w.Code)
					}
				})
			}
			for _, answer := range []string{"Tiananmen Square", " tIANANMEN\t\u00a0sQUARE\n", "Tian'anmen Square",
				"Tian’anmen Square", "Tianʼanmen Square", "天安门广场", "天安門廣場"} {
				w := request(http.MethodPost, tc.ip, "", "", media, answerForm(answerState, answer))
				token := captchaPrize.FindStringSubmatch(w.Body.String())
				want := d.seed.core(tag, "recovery_"+d.seed.hex(32, "captcha-recovery-token"))
				if w.Code != 200 || len(token) != 2 || token[1] != want || d.DecodeCanary(token[1]) != tag {
					t.Fatalf("answer %q did not release the existing recovery token", answer)
				}
			}
		})
	}
}
