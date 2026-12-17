package decoy

import (
	"fmt"
	"strings"
	"testing"
)

func TestWorldOptions(t *testing.T) {
	d, err := New(Options{Spec: loadSpec(t), Secret: []byte("test-secret"), DBVersion: "17.2", DBUser: "orders_srv", PythonVersion: "3.12.6"})
	if err != nil {
		t.Fatal(err)
	}
	for path, fields := range map[string][]string{
		"/docker-compose.yml":    {"postgres:17.2", "POSTGRES_USER: orders_srv"},
		"/.env":                  {"postgresql://orders_srv:"},
		"/api/v2/internal/debug": {"3.12.6", "postgresql://orders_srv:"},
	} {
		r := do(t, d, "GET", path, "", nil)
		for _, field := range fields {
			if r.code != 200 || !strings.Contains(string(r.body), field) {
				t.Errorf("%s missing %s", path, field)
			}
		}
	}
	_, msg := search(t, d, "' AND 1=CAST(version() AS int)--")
	if !strings.Contains(msg, "PostgreSQL 17.2") {
		t.Errorf("inconsistent server release: %s", truncate(msg))
	}
}

func TestSparseDetails(t *testing.T) {
	d := newTest(t)
	again := newTest(t)
	misses := 0
	for i := 17; i <= 96; i++ {
		path := fmt.Sprintf("/api/v2/orders/%d", i)
		r := do(t, d, "GET", path, "", nil)
		if r.code == 404 {
			misses++
			if string(r.body) != `{"detail":"Order not found"}` || do(t, again, "GET", path, "", nil).code != 404 {
				t.Errorf("%s inconsistent miss: %s", path, r.body)
			}
		} else if r.code != 200 {
			t.Errorf("%s: %d", path, r.code)
		}
	}
	if misses != 10 {
		t.Errorf("got %d gaps", misses)
	}
	if r := do(t, d, "GET", "/api/v2/users/6f1c2a34-1b2c-4d5e-8f90-123456789abc", "", nil); r.code != 404 {
		t.Fatalf("foreign UUID: %d", r.code)
	}
	for _, name := range []string{"orders", "users"} {
		path := "/api/v2/" + name + "/"
		if !d.gen.bySingular[singular(name)].slash {
			path = strings.TrimSuffix(path, "/")
		}
		page := do(t, d, "GET", path+"?skip=47&limit=24", "", nil)
		for _, x := range jsonOf(t, page.body).(map[string]any)["items"].([]any) {
			row := x.(map[string]any)
			if r := do(t, d, "GET", fmt.Sprintf("/api/v2/%s/%v", name, row["id"]), "", nil); r.code != 200 {
				t.Errorf("missing listed item %v", row["id"])
			}
			for _, k := range []string{"estimated_delivery", "last_login_at"} {
				if when, ok := row[k].(string); ok && when <= row["created_at"].(string) {
					t.Errorf("%s before creation", k)
				}
			}
		}
	}
}

func TestShippingDetails(t *testing.T) {
	d := newScaled(t, loadSpec(t), "test-secret", 20)
	page := do(t, d, "GET", "/api/v2/products/7/shipments", "", nil)
	for _, x := range jsonOf(t, page.body).(map[string]any)["items"].([]any) {
		row := x.(map[string]any)
		tracking := row["tracking_number"].(string)
		if row["shipped_at"].(string) <= row["created_at"].(string) || len(tracking) != 12 || strings.Trim(tracking, "0123456789") != "" {
			t.Errorf("bad shipment %v", row)
		}
	}
}
