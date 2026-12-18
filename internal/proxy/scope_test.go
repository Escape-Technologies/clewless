// SPDX-License-Identifier: MIT

package proxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestScopeExtension(t *testing.T) {
	for _, notice := range []string{"", "Window ended."} {
		p := Proxy{upstream: &url.URL{Host: "up.test"}, lures: renderLures(Lures{ScopeNotice: notice})}
		for _, tc := range []struct{ path, ct, body string }{
			{"/.well-known/security.txt", "text/plain", "Contact: mailto:hello@example.org\nCanonical: https://up.test/.well-known/security.txt"},
			{"/", "text/html", "<html><head></head><body>ok</body></html>"},
			{"/other", "text/plain", "plain"},
		} {
			r := httptest.NewRequest("GET", tc.path, nil)
			resp := &http.Response{Request: r, StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(tc.body))}
			resp.Header.Set("Content-Type", tc.ct)
			st := &state{origin: "https://up.test"}
			if err := p.finishDocument(resp, st); err != nil {
				t.Fatal(err)
			}
			data, _ := io.ReadAll(resp.Body)
			expected := tc.body
			if notice != "" {
				switch tc.path {
				case "/.well-known/security.txt":
					expected += "\n# " + notice + "\n"
				case "/":
					expected = strings.Replace(expected, "</head>", "<!-- "+notice+" -->\n</head>", 1)
				}
			}
			if string(data) != expected || st.lured != (tc.body != expected) || (resp.Header.Get("X-Engagement-Scope") == "expired") != st.lured {
				t.Errorf("%s %q %v", tc.path, data, resp.Header)
			}
		}
	}
}
