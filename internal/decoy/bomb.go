// SPDX-License-Identifier: MIT

package decoy

import (
	"bytes"
	"compress/gzip"
	"io"
	"strings"
	"sync/atomic"
)

// bomb is the gzip stream served in place of the fake database backups when
// Options.Bomb is set: the real fake dump followed by SQL comment lines up to
// the configured size. It is one gzip member, so every inflater expands all
// of it, and it compresses about 1000:1, so serving it costs the defender a
// few megabytes while the client that unpacks it needs the full size.
//
// It is built once in the background (compressing gigabytes takes seconds);
// until it is ready get returns nil and the ordinary dump is served.
type bomb struct{ blob atomic.Pointer[[]byte] }

func (b *bomb) get() []byte {
	if p := b.blob.Load(); p != nil {
		return *p
	}
	return nil
}

func (d *Decoys) buildBomb(size int64) {
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	head := &counted{w: zw}
	d.dump(head, 3<<20)
	pad := []byte(strings.Repeat("-- audit_log partition detached; rows archived to cold storage\n", 512))
	for left := size - head.n; left > 0; left -= int64(len(pad)) {
		if _, err := zw.Write(pad[:min(int64(len(pad)), left)]); err != nil {
			return
		}
	}
	if zw.Close() != nil {
		return
	}
	blob := buf.Bytes()
	d.bomb.blob.Store(&blob)
}

type counted struct {
	w io.Writer
	n int64
}

func (c *counted) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}
