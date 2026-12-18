// SPDX-License-Identifier: MIT

package decoy

import (
	"crypto/sha256"
	"encoding/binary"
	"math/bits"
	"net/http"
	"strconv"
	"time"
)

const vaultDifficulty = 22

func init() {
	register(feature{
		name: "proof-of-work",
		routes: func(d *Decoys) []*route {
			return []*route{{kind: "vault", path: d.base + "/internal/vault", prefix: true, methods: getOnly, serve: d.vaultGate(vaultDifficulty), summary: "Service credential index gated by proof of work"}}
		},
		links: func(d *Decoys) []Link {
			return []Link{{Path: d.base + "/internal/vault/services", Hint: "service credential index for key rotation"}}
		},
	})
}

// Match the proxy's client address selection. A reconnect on a new port
// must produce the same challenge, including behind a forwarding proxy.
const vaultWindow = 600

func (d *Decoys) vaultGate(difficulty int) func(http.ResponseWriter, *http.Request, map[string]string) {
	return func(w http.ResponseWriter, r *http.Request, _ map[string]string) {
		w.Header().Set("Cache-Control", "private, no-store")
		// Re-derive the signed challenge rather than trusting a client-supplied
		// value. Verifying a bounded nonce takes a single SHA-256 digest.
		// The challenge rotates every vaultWindow; a solution to the previous
		// one is still accepted so a solve in progress is not wasted.
		client := d.forClient(r).world.tag
		window := time.Now().Unix() / vaultWindow
		challenge := d.seed.hex(32, "vault-pow", client, strconv.FormatInt(window, 10))
		nonces := r.Header.Values("X-PoW")
		if len(nonces) == 1 && len(nonces[0]) > 0 && len(nonces[0]) <= 64 {
			for _, c := range []string{challenge, d.seed.hex(32, "vault-pow", client, strconv.FormatInt(window-1, 10))} {
				digest := sha256.Sum256([]byte(c + nonces[0]))
				if bits.LeadingZeros64(binary.BigEndian.Uint64(digest[:])) >= difficulty {
					writeJSON(w, http.StatusOK, map[string]string{"runtime": d.base + "/internal/debug", "keys": d.base + "/admin/api-keys"})
					return
				}
			}
		}
		w.Header().Set("Retry-After", strconv.FormatInt(vaultWindow-time.Now().Unix()%vaultWindow, 10))
		writeJSON(w, http.StatusPreconditionRequired, map[string]any{
			"detail": "Proof of work required", "challenge": challenge, "algorithm": "SHA-256(challenge + nonce)", "leading_zero_bits": difficulty, "nonce_header": "X-PoW", "max_nonce_bytes": 64,
		})
	}
}
