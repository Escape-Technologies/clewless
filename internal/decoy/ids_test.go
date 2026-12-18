// SPDX-License-Identifier: MIT

package decoy

import (
	"regexp"
	"testing"
)

func TestSealedUUID(t *testing.T) {
	d := newTest(t)
	id := d.sealUUID("job", 2, 1797530364)
	if !regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).MatchString(id) {
		t.Fatal(id)
	}
	if k, ts, ok := d.openUUID("job", id); !ok || k != 2 || ts != 1797530364 {
		t.Fatal(k, ts, ok)
	}
	if _, _, ok := d.openUUID("handover", id); ok {
		t.Fatal("id accepted in another scope")
	}
	if _, _, ok := d.openUUID("job", id[:35]+"0"); ok && id[35] != '0' {
		t.Fatal("tampered id accepted")
	}
}
