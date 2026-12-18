// SPDX-License-Identifier: MIT

package main

import (
	"os/exec"
	"path/filepath"
	"testing"
)

func TestVersion(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "clewless.exe")
	build := exec.Command("go", "build", "-ldflags", "-X main.version=v1.2.3", "-o", bin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	out, err := exec.Command(bin, "-version").Output()
	if err != nil || string(out) != "clewless v1.2.3\n" {
		t.Fatalf("-version: got %q, %v", out, err)
	}
}
