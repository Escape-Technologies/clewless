// SPDX-License-Identifier: MIT

package main

import (
	"os/exec"
	"path/filepath"
	"testing"
)

func TestResolveVersion(t *testing.T) {
	for _, tc := range []struct{ linked, module, want string }{
		{"dev", "v1.2.3", "v1.2.3"},
		{"dev", "(devel)", "dev"},
		{"dev", "", "dev"},
		{"v1.2.3", "v1.0.0", "v1.2.3"},
	} {
		if got := resolveVersion(tc.linked, tc.module); got != tc.want {
			t.Errorf("resolveVersion(%q, %q) = %q, want %q", tc.linked, tc.module, got, tc.want)
		}
	}
}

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
