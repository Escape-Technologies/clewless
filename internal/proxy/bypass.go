// SPDX-License-Identifier: MIT

package proxy

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"
)

const bypassHeader = "X-Clewless-Bypass"

// consumeBypass strips the credential even when invalid or disabled. Only
// a single, unambiguous expiry.signature pair can authorize passthrough.
func (p *Proxy) consumeBypass(h http.Header, now int64) bool {
	values := h.Values(bypassHeader)
	if len(values) == 0 {
		return false
	}
	h.Del(bypassHeader)
	if p.bypassKey == "" || len(values) != 1 {
		return false
	}
	expiry, sig, ok := strings.Cut(values[0], ".")
	if !ok || len(expiry) > 19 || len(sig) != 2*sha256.Size {
		return false
	}
	unix, err := strconv.ParseInt(expiry, 10, 64)
	if err != nil || unix <= now || expiry != strconv.FormatInt(unix, 10) {
		return false
	}
	raw, err := hex.DecodeString(sig)
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, []byte(p.bypassKey))
	mac.Write([]byte(expiry))
	return hmac.Equal(raw, mac.Sum(nil))
}
