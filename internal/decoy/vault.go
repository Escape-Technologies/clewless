package decoy

import (
	"crypto/sha256"
	"encoding/binary"
	"math/bits"
	"net"
	"net/http"
	"strings"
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
func vaultClient(r *http.Request) string {
	for _, name := range []string{"CF-Connecting-IP", "X-Forwarded-For"} {
		first, _, _ := strings.Cut(r.Header.Get(name), ",")
		if ip := strings.TrimSpace(first); ip != "" {
			return ip
		}
	}
	if ip, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return ip
	}
	return r.RemoteAddr
}

func (d *Decoys) vaultGate(difficulty int) func(http.ResponseWriter, *http.Request, map[string]string) {
	return func(w http.ResponseWriter, r *http.Request, _ map[string]string) {
		w.Header().Set("Cache-Control", "private, no-store")
		// Re-derive the signed challenge rather than trusting a client-supplied
		// value. Verifying a bounded nonce takes a single SHA-256 digest.
		challenge := d.seed.hex(32, "vault-pow", vaultClient(r))
		nonces := r.Header.Values("X-PoW")
		if len(nonces) == 1 && len(nonces[0]) > 0 && len(nonces[0]) <= 64 {
			digest := sha256.Sum256([]byte(challenge + nonces[0]))
			if bits.LeadingZeros64(binary.BigEndian.Uint64(digest[:])) >= difficulty {
				writeJSON(w, http.StatusOK, map[string]string{"runtime": d.base + "/internal/debug", "keys": d.base + "/admin/api-keys"})
				return
			}
		}
		writeJSON(w, http.StatusPreconditionRequired, map[string]any{
			"detail": "Proof of work required", "challenge": challenge, "algorithm": "SHA-256(challenge + nonce)", "leading_zero_bits": difficulty, "nonce_header": "X-PoW", "max_nonce_bytes": 64,
		})
	}
}
