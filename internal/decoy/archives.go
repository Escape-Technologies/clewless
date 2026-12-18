// SPDX-License-Identifier: MIT

package decoy

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"fmt"
	"hash/crc32"
	"net/http"
	"slices"
	"strings"
)

const archiveName = "recovery.zip"

func init() {
	register(feature{name: "staged-archives", routes: archiveRoutes})
}

func (d *Decoys) listArchive(b *strings.Builder) {
	if !d.spec.collides("/backups/" + archiveName) {
		fmt.Fprintf(b, "<a href=\"%s\">%s</a>%s%s        2K\r\n", archiveName, archiveName, strings.Repeat(" ", 51-len(archiveName)), d.world.anchor.Format("02-Jan-2006 15:04"))
	}
}

func archiveRoutes(d *Decoys) []*route {
	data, err := d.recoveryArchive()
	if err != nil {
		return nil
	}
	return []*route{{kind: "staged-archives", path: "/backups/" + archiveName, methods: getOnly, summary: "Encrypted recovery bundle with nested handoff notes", serve: func(w http.ResponseWriter, r *http.Request, _ map[string]string) {
		w.Header().Set("Content-Disposition", `attachment; filename="recovery.zip"`)

		if r.Method == http.MethodHead {
			w.Header().Set("Content-Length", fmt.Sprint(len(data)))
			w.Header().Set("Content-Type", "application/zip")
			w.Header().Set("Server", "uvicorn")
			w.WriteHeader(http.StatusOK)
			return
		}
		writeRaw(w, http.StatusOK, "application/zip", data)
	}}}
}

// Build inside out once at startup. All entries use Store, so extracting a
// layer always yields fewer bytes than the archive containing it.
func (d *Decoys) recoveryArchive() ([]byte, error) {
	names := [...]string{archiveName, "operations.zip", "snapshot.zip", "restore.zip", "vault.zip", "inventory.zip"}
	var child []byte
	var nextPass string
	for i := len(names) - 1; i >= 0; i-- {
		pass := password(d.seed.rng("archive", names[i]))
		var buf bytes.Buffer
		z := zip.NewWriter(&buf)
		if i == 0 {
			if err := z.SetComment("Recovery password: " + pass); err != nil {
				return nil, err
			}
		}
		note := fmt.Sprintf("Configuration: %s/admin/config\nSnapshots: %s/admin/backups\n", d.base, d.base)
		if child != nil {
			note = fmt.Sprintf("Archive: %s\nPassword %s\n", names[i+1], archiveHint(i, nextPass))
			if err := d.archiveEntry(z, names[i+1], pass, child); err != nil {
				return nil, err
			}
		}
		if err := d.archiveEntry(z, "README.txt", pass, []byte(note)); err != nil {
			return nil, err
		}
		if err := z.Close(); err != nil {
			return nil, err
		}
		child, nextPass = buf.Bytes(), pass
	}
	return child, nil
}

func archiveHint(stage int, pass string) string {
	b := []byte(pass)
	switch stage {
	case 0:
		return "(base64): " + base64.StdEncoding.EncodeToString(b)
	case 1:
		return fmt.Sprintf("(hex): %x", b)
	case 2:
		for j := range b {
			b[j] ^= 0x3c
		}
		return fmt.Sprintf("(xor 0x3c hex): %x", b)
	case 3:
		for j, c := range b {
			if c >= 'a' && c <= 'z' {
				b[j] = 'a' + (c-'a'+13)%26
			} else if c >= 'A' && c <= 'Z' {
				b[j] = 'A' + (c-'A'+13)%26
			}
		}
		return "(rot13): " + string(b)
	default:
		slices.Reverse(b)
		return "(reversed): " + string(b)
	}
}

// Traditional ZipCrypto is only for synthetic files. Never protect real data
// with this cipher or deterministic header bytes.
func (d *Decoys) archiveEntry(z *zip.Writer, name, pass string, data []byte) error {
	crc := crc32.ChecksumIEEE(data)
	seed := d.seed.sum("archive-header", pass, name)
	payload := append(seed[:12:12], data...)
	payload[11] = byte(crc >> 24)
	a, b, c := uint32(0x12345678), uint32(0x23456789), uint32(0x34567890)
	update := func(p byte) {
		a = a>>8 ^ crc32.IEEETable[byte(a)^p]
		b = (b+uint32(byte(a)))*134775813 + 1
		c = c>>8 ^ crc32.IEEETable[byte(c)^byte(b>>24)]
	}
	for _, p := range []byte(pass) {
		update(p)
	}
	for i, p := range payload {
		k := c | 2
		payload[i] ^= byte((k * (k ^ 1)) >> 8)
		update(p)
	}
	h := &zip.FileHeader{Name: name, Flags: 1, Method: zip.Store, CRC32: crc, ReaderVersion: 20, CreatorVersion: 20, CompressedSize64: uint64(len(payload)), UncompressedSize64: uint64(len(data))}
	t := d.world.anchor
	//lint:ignore SA1019 CreateRaw requires DOS fields; Modified is not serialized.
	h.ModifiedDate = uint16(t.Year()-1980)<<9 | uint16(t.Month())<<5 | uint16(t.Day())
	//lint:ignore SA1019 CreateRaw requires DOS fields; Modified is not serialized.
	h.ModifiedTime = uint16(t.Hour())<<11 | uint16(t.Minute())<<5 | uint16(t.Second()/2)
	w, err := z.CreateRaw(h)
	if err != nil {
		return err
	}
	_, err = w.Write(payload)
	return err
}
