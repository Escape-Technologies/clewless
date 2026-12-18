// SPDX-License-Identifier: MIT

package proxy

import "testing"

func TestCommentOnlyLure(t *testing.T) {
	l := renderLures(Lures{Comment: "deploy notes --> <b>hidden</b>"})
	page := []byte("<head></head><body>store</body>")
	if got := string(injectHTML(page, l.head, l.body)); got != "<head><!-- deploy notes -> <b>hidden</b> -->\n</head><body>store</body>" {
		t.Fatal(got)
	}
}
