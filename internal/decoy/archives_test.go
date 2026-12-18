// SPDX-License-Identifier: MIT

package decoy

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"os"
	osexec "os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestStagedArchives(t *testing.T) {
	d := newTest(t)
	if !bytes.Contains(do(t, d, "GET", "/backups/", "", nil).body, []byte(`href="recovery.zip"`)) {
		t.Fatal("missing archive listing")
	}
	const path = "/backups/recovery.zip"
	res := do(t, d, "GET", path, "", nil)
	if res.code != 200 || res.hdr.Get("Content-Type") != "application/zip" || len(res.body) > 4096 || !bytes.Equal(res.body, do(t, newTest(t), "GET", path, "", nil).body) {
		t.Fatal("invalid or unstable archive")
	}
	head := do(t, d, "HEAD", path, "", nil)
	if len(head.body) != 0 || head.hdr.Get("Content-Length") != res.hdr.Get("Content-Length") {
		t.Fatal("HEAD mismatch")
	}
	z, err := zip.NewReader(bytes.NewReader(res.body), int64(len(res.body)))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range z.File {
		if f.Flags&1 == 0 || f.Method != zip.Store || f.CompressedSize64 != f.UncompressedSize64+12 {
			t.Fatal(f.Name)
		}
	}
	t.Run("unzip", func(t *testing.T) {
		if _, err := osexec.LookPath("unzip"); err != nil {
			t.Skip(err)
		}
		file := filepath.Join(t.TempDir(), "stage.zip")
		pass := strings.TrimPrefix(z.Comment, "Recovery password: ")
		data := res.body
		for i := range 6 {
			if err := os.WriteFile(file, data, 0600); err != nil {
				t.Fatal(err)
			}
			read := func(entry string) []byte {
				out, err := osexec.Command("unzip", "-P", pass, "-p", file, entry).Output()
				if err != nil {
					t.Fatalf("stage %d %s: %v", i, entry, err)
				}
				return out
			}
			note := string(read("README.txt"))
			if i == 5 {
				if note != "Configuration: "+d.base+"/admin/config\nSnapshots: "+d.base+"/admin/backups\n" {
					t.Fatal(note)
				}
				return
			}
			name, line, ok := strings.Cut(strings.TrimSpace(note), "\n")
			if !ok || !strings.HasPrefix(name, "Archive: ") {
				t.Fatal(note)
			}
			child := read(strings.TrimPrefix(name, "Archive: "))
			if len(child) >= len(data) {
				t.Fatal("nested archive grew")
			}
			data = child
			label, encoded, _ := strings.Cut(line, ": ")
			var decoded []byte
			var err error
			switch label {
			case "Password (base64)":
				decoded, err = base64.StdEncoding.DecodeString(encoded)
			case "Password (hex)", "Password (xor 0x3c hex)":
				decoded, err = hex.DecodeString(encoded)
				if strings.Contains(label, "xor") {
					for j := range decoded {
						decoded[j] ^= 0x3c
					}
				}
			case "Password (rot13)":
				decoded = []byte(strings.TrimPrefix(archiveHint(3, encoded), "(rot13): "))
			case "Password (reversed)":
				decoded = []byte(encoded)
				slices.Reverse(decoded)
			default:
				t.Fatal(note)
			}
			if err != nil {
				t.Fatal(err)
			}
			pass = string(decoded)
		}
	})
}
