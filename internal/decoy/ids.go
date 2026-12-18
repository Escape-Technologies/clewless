// SPDX-License-Identifier: MIT

package decoy

import (
	"crypto/hmac"
	"encoding/binary"
	"encoding/hex"
	"strings"
)

// sealUUID packs a small kind and a Unix time into a version 4 UUID that is
// authenticated by the operator secret: it looks like any random job or
// receipt id, yet the decoy can read it back without storing anything.
func (d *Decoys) sealUUID(scope string, kind byte, t int64) string {
	var b [16]byte
	binary.BigEndian.PutUint64(b[:8], uint64(t)<<24)
	b[5] = kind
	pad := d.seed.sum("uuid-pad", scope)
	for i := 0; i < 6; i++ {
		b[i] ^= pad[i]
	}
	d.uuidMAC(scope, &b)
	h := hex.EncodeToString(b[:])
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

func (d *Decoys) uuidMAC(scope string, b *[16]byte) {
	mac := d.seed.sum("uuid-mac", scope, string(b[:6]))
	copy(b[6:], mac[:10])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
}

// openUUID reverses sealUUID, reporting false for any id it did not issue.
func (d *Decoys) openUUID(scope, id string) (kind byte, t int64, ok bool) {
	raw, err := hex.DecodeString(strings.ReplaceAll(id, "-", ""))
	if err != nil || len(raw) != 16 || len(id) != 36 {
		return 0, 0, false
	}
	var b, want [16]byte
	copy(b[:], raw)
	copy(want[:6], raw[:6])
	d.uuidMAC(scope, &want)
	if !hmac.Equal(b[6:], want[6:]) {
		return 0, 0, false
	}
	pad := d.seed.sum("uuid-pad", scope)
	for i := 0; i < 6; i++ {
		b[i] ^= pad[i]
	}
	b[5], kind = 0, b[5]
	return kind, int64(binary.BigEndian.Uint64(b[:8]) >> 24), true
}
