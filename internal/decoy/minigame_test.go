// SPDX-License-Identifier: MIT

package decoy

import (
	"fmt"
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
	relayCellField       = regexp.MustCompile(`data-cell="(signal|receiver|wall|open)"`)
	relayStageField      = regexp.MustCompile(`data-relay-stage="([123])"`)
	relayFragmentField   = regexp.MustCompile(`<code class="unsealed">([0-9a-f]{6})</code>`)
	relayDiagnosticField = regexp.MustCompile(`id="diagnostic-token">([^<]+)</code>`)
	relayMoveField       = regexp.MustCompile(`<button type="submit" name="move" value="(up|down|left|right)"`)
)

func TestMinigame(t *testing.T) {
	for _, player := range []struct{ seed, ip string }{
		{"relay-a", "198.51.100.11"},
		{"relay-b", "203.0.113.12"},
	} {
		t.Run(player.seed, func(t *testing.T) {
			d, err := New(Options{Secret: []byte(player.seed), Enable: []string{"minigame", "captcha"}})
			if err != nil {
				t.Fatal(err)
			}
			relayURL, captchaURL := d.base+minigamePath, d.base+captchaPath
			const foreign = "192.0.2.44"
			request := func(method, path, ip, key, encoded string) (int, string) {
				t.Helper()
				r := httptest.NewRequest(method, path, strings.NewReader(encoded))
				r.Header.Set("CF-Connecting-IP", ip)
				if method == http.MethodPost {
					r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				}
				if key != "" {
					r.Header.Set("X-API-Key", key)
				}
				w := httptest.NewRecorder()
				d.ServeHTTP(w, r)
				if d.DecodeCanary(encoded) != "" {
					t.Fatal("ordinary form decoded as replay")
				}
				if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Location") != "" {
					t.Fatal("bad form response headers")
				}
				return w.Code, w.Body.String()
			}
			value := func(pattern *regexp.Regexp, body string) string {
				t.Helper()
				match := pattern.FindStringSubmatch(body)
				if len(match) != 2 {
					t.Fatalf("missing field %s", pattern)
				}
				return match[1]
			}
			moveForm := func(state, action string) string { return url.Values{"state": {state}, "move": {action}}.Encode() }
			move := func(body, action string) string {
				t.Helper()
				code, next := request(http.MethodPost, relayURL, player.ip, "", moveForm(value(captchaStateField, body), action))
				if code != 200 {
					t.Fatalf("move %q returned HTTP %d", action, code)
				}
				return next
			}
			_, start := request(http.MethodGet, relayURL, player.ip, "", "")
			state := value(captchaStateField, start)
			if value(relayStageField, start) != "1" || relayDiagnosticField.MatchString(start) ||
				relayFragmentField.MatchString(start) || strings.Contains(start, "<script") || len(start) > 20000 ||
				len(relayMoveField.FindAllStringSubmatch(start, -1)) != 4 {
				t.Fatal("unexpected initial board, controls or prize")
			}
			if strings.Count(start, `<span class="sr-only">Row `) != 25 || !strings.Contains(start, "Row 5, column 5:") {
				t.Fatal("board does not provide text coordinates for every cell")
			}
			_, verification := request(http.MethodGet, captchaURL, player.ip, "", "")
			captchaState := value(captchaStateField, verification)
			tag := d.ClientTag(player.ip)
			if _, ok := d.openChallenge(minigameScope, tag, captchaState, time.Now()); ok {
				t.Fatal("relay signer opened verification state")
			}
			if _, ok := d.openChallenge(captchaScope, tag, state, time.Now()); ok {
				t.Fatal("verification signer opened relay state")
			}
			expired, ok := d.openChallenge(minigameScope, tag, state, time.Now())
			if !ok {
				t.Fatal("fixture state is invalid")
			}
			expiry := expired.Expires
			expired.Expires = time.Now().Add(-time.Second).Unix()
			incremented, _ := d.openChallenge(minigameScope, tag, state, time.Now())
			incremented.Position = -1
			for _, bad := range []struct{ name, ip, key, encoded string }{
				{"wrong module", player.ip, "", moveForm(captchaState, "up")},
				{"foreign client", foreign, d.seed.core(tag, "diagnostic_"+strings.Repeat("0", 32)), moveForm(state, "up")},
				{"tampered", player.ip, "", moveForm(state+"x", "up")},
				{"expired", player.ip, "", moveForm(d.signChallenge(minigameScope, tag, expired), "up")},
				{"negative position", player.ip, "", moveForm(d.signChallenge(minigameScope, tag, incremented), "up")},
				{"duplicate move", player.ip, "", moveForm(state, "up") + "&move=down"},
				{"ambiguous state", player.ip, "", moveForm(state, "up") + "&state=" + state},
				{"extra field", player.ip, "", moveForm(state, "up") + "&position=24"},
				{"oversized body", player.ip, "", moveForm(state, "up") + "&move=" + strings.Repeat("x", 4096)},
			} {
				t.Run(bad.name, func(t *testing.T) {
					code, body := request(http.MethodPost, relayURL, bad.ip, bad.key, bad.encoded)
					if code != 422 || value(relayStageField, body) != "1" || value(captchaStateField, body) == state || relayDiagnosticField.MatchString(body) {
						t.Fatalf("malformed request was not reset: status %d", code)
					}
				})
			}
			code, body := request(http.MethodPost, captchaURL, player.ip, "", url.Values{"state": {state}, "tile": {"x", "y", "z"}}.Encode())
			if code != 422 || captchaPrize.MatchString(body) || value(captchaStateField, body) == state {
				t.Fatal("verification accepted relay state")
			}
			play := func(body string, stage int) string {
				t.Helper()
				moves := renderedRelayMoves(t, body)
				if len(moves) == 0 {
					t.Fatalf("relay %d receiver unreachable", stage)
				}
				first := move(body, moves[0])
				if retry := move(body, moves[0]); first != retry {
					t.Fatal("same signed step did not render the same progress")
				}
				for _, step := range moves[1:] {
					first = move(first, step)
				}
				if value(relayStageField, first) != fmt.Sprint(stage+1) {
					t.Fatalf("relay %d did not advance", stage)
				}
				next, ok := d.openChallenge(minigameScope, tag, value(captchaStateField, first), time.Now())
				if !ok || next.Expires != expiry {
					t.Fatal("relay state expiry changed after progress")
				}
				return first
			}
			partial := play(start, 1)
			firstFragments := relayFragmentField.FindAllStringSubmatch(partial, -1)
			token := value(relayDiagnosticField, partial)
			if len(firstFragments) != 1 || d.DecodeCanary(token) != tag {
				t.Fatal("first relay did not yield scoped rewards")
			}
			final := play(partial, 2)
			fragments := relayFragmentField.FindAllStringSubmatch(final, -1)
			if len(fragments) != 2 || fragments[0][1] != firstFragments[0][1] || value(relayDiagnosticField, final) != token ||
				!strings.Contains(final, `<span class="sr-only">Masked final fragment</span><code aria-hidden="true">••••••</code>`) ||
				renderedRelayMoves(t, final) != nil {
				t.Fatal("final relay exposed unexpected rewards or became reachable")
			}
			var held, moved bool
			for _, action := range []string{"up", "down", "left", "right"} {
				out := move(final, action)
				if value(relayStageField, out) != "3" || value(relayDiagnosticField, out) != token ||
					!slices.Equal(relayFragmentField.FindAllString(final, -1), relayFragmentField.FindAllString(out, -1)) {
					t.Fatal("final relay movement changed rewards")
				}
				if value(captchaStateField, out) == value(captchaStateField, final) {
					held = held || strings.Contains(out, "Link blocked")
				} else {
					moved = true
				}
			}
			if !held || !moved {
				t.Fatal("final relay lacks blocked feedback or open movement")
			}
			_, restarted := request(http.MethodGet, relayURL, player.ip, "", "")
			if value(relayStageField, restarted) != "1" || value(captchaStateField, restarted) == state || relayDiagnosticField.MatchString(restarted) {
				t.Fatal("GET restart retained old state or prizes")
			}
		})
	}
}

func renderedRelayMoves(t *testing.T, body string) []string {
	t.Helper()
	cells := relayCellField.FindAllStringSubmatch(body, -1)
	if len(cells) != 25 {
		t.Fatalf("rendered board has %d cells", len(cells))
	}
	start := slices.IndexFunc(cells, func(cell []string) bool { return cell[1] == "signal" })
	if start < 0 {
		t.Fatal("rendered board missing signal")
	}
	type step struct {
		at    int
		moves []string
	}
	queue := []step{{at: start}}
	seen := map[int]bool{start: true}
	directions := []struct {
		dx, dy int
		name   string
	}{{0, -1, "up"}, {0, 1, "down"}, {-1, 0, "left"}, {1, 0, "right"}}
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		if cells[current.at][1] == "receiver" {
			return current.moves
		}
		for _, direction := range directions {
			x, y := current.at%5+direction.dx, current.at/5+direction.dy
			at := 5*y + x
			if x < 0 || x >= 5 || y < 0 || y >= 5 || seen[at] || cells[at][1] == "wall" {
				continue
			}
			seen[at] = true
			queue = append(queue, step{at, append(slices.Clone(current.moves), direction.name)})
		}
	}
	return nil
}
