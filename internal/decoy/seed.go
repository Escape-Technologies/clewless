// SPDX-License-Identifier: MIT

package decoy

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"strconv"
	"strings"
)

// seeder turns the operator secret into deterministic randomness. Every
// generated value is drawn from an RNG keyed by HMAC(secret, labels), so the
// same labels always give the same content and nothing needs to be stored.
type seeder struct{ key []byte }

func (s seeder) sum(parts ...string) [32]byte {
	m := hmac.New(sha256.New, s.key)
	for _, p := range parts {
		m.Write([]byte(p))
		m.Write([]byte{0})
	}
	var out [32]byte
	copy(out[:], m.Sum(nil))
	return out
}

func (s seeder) rng(parts ...string) *rand.Rand {
	h := s.sum(parts...)
	return rand.New(rand.NewPCG(binary.LittleEndian.Uint64(h[:8]), binary.LittleEndian.Uint64(h[8:16])))
}

func (s seeder) hex(n int, parts ...string) string {
	var b strings.Builder
	for i := 0; b.Len() < n; i++ {
		h := s.sum(append(parts, strconv.Itoa(i))...)
		b.WriteString(hex.EncodeToString(h[:]))
	}
	return b.String()[:n]
}

// uuid returns a version 4 UUID derived from the labels.
func (s seeder) uuid(parts ...string) string {
	h := s.sum(parts...)
	return formatUUID(h[:16])
}

func formatUUID(b []byte) string {
	u := make([]byte, 16)
	copy(u, b)
	u[6] = u[6]&0x0f | 0x40
	u[8] = u[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
}

func pick[T any](r *rand.Rand, xs []T) T { return xs[r.IntN(len(xs))] }

const (
	lowerAlnum = "abcdefghijklmnopqrstuvwxyz0123456789"
	mixedAlnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	upper32    = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	b64chars   = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	bcryptB64  = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
)

func randStr(r *rand.Rand, n int, alphabet string) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[r.IntN(len(alphabet))]
	}
	return string(b)
}

func randUUID(r *rand.Rand) string {
	b := make([]byte, 16)
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return formatUUID(b)
}

// bcrypt returns a string shaped like a bcrypt hash. It is not a real hash of
// anything, so it cannot be cracked into a password that works elsewhere.
func bcrypt(r *rand.Rand) string {
	return "$2b$12$" + randStr(r, 53, bcryptB64)
}
