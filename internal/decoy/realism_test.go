// SPDX-License-Identifier: MIT

package decoy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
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
		for _, x := range jsonOf(t, page.body).([]any) {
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
	page := do(t, d, "GET", "/api/v2/orders/7/shipments", "", nil)
	for _, x := range jsonOf(t, page.body).([]any) {
		row := x.(map[string]any)
		tracking := row["tracking_number"].(string)
		if row["shipped_at"].(string) <= row["created_at"].(string) || len(tracking) != 12 || strings.Trim(tracking, "0123456789") != "" {
			t.Errorf("bad shipment %v", row)
		}
	}
}

// keysOf returns the top-level keys of a JSON object in the order sent.
func keysOf(t *testing.T, raw []byte) []string {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		t.Fatalf("not an object: %s", truncate(string(raw)))
	}
	var keys []string
	for dec.More() {
		k, _ := dec.Token()
		keys = append(keys, k.(string))
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			t.Fatal(err)
		}
	}
	return keys
}

// Real lists are bare arrays whose objects keep the schema's declared key
// order; the decoy lists follow the same convention.
func TestListShapeAndKeyOrder(t *testing.T) {
	raw, err := os.ReadFile("testdata/shop_openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	ordered, err := ParseSpec(raw)
	if err != nil {
		t.Fatal(err)
	}
	exact, err := New(Options{Spec: ordered, Secret: []byte("test-secret")})
	if err != nil {
		t.Fatal(err)
	}
	want := func(schema string) string { return strings.Join(exact.spec.keyOrder(schema), ",") }
	for path, schema := range map[string]string{"/api/v2/products/3": "Product", "/api/v2/orders/5": "Order", "/api/v2/testimonials/2": "Testimonial"} {
		if got := strings.Join(keysOf(t, do(t, exact, "GET", path, "", nil).body), ","); got != want(schema) {
			t.Errorf("%s keys %s, want %s", path, got, want(schema))
		}
	}
	if want("Product") != "name,description,price,stock,color,material,size,image_url,id,created_at" {
		t.Errorf("ParseSpec order: %s", want("Product"))
	}
	// Without ParseSpec the order is reconstructed; for Product it is exact.
	d := newTest(t)
	list := do(t, d, "GET", "/api/v2/products/?limit=3", "", nil)
	var items []json.RawMessage
	if err := json.Unmarshal(list.body, &items); err != nil || len(items) != 3 {
		t.Fatalf("list is not a bare array of 3: %s", truncate(string(list.body)))
	}
	if got := strings.Join(keysOf(t, items[0]), ","); got != want("Product") {
		t.Errorf("reconstructed order %s", got)
	}
	doc := jsonOf(t, do(t, d, "GET", "/api/v2/openapi.json", "", nil).body).(map[string]any)
	sc := doc["paths"].(map[string]any)["/api/v2/products/"].(map[string]any)["get"].(map[string]any)["responses"].(map[string]any)["200"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	if sc["type"] != "array" || sc["title"] != "Response List Products Api V2 Products  Get" {
		t.Errorf("documented list schema: %v", sc)
	}
	if doc["info"].(map[string]any)["title"] != "Example Shop API" {
		t.Errorf("document title %v", doc["info"])
	}
	if root := jsonOf(t, do(t, d, "GET", "/api/v2", "", nil).body).(map[string]any); root["name"] != "Example Shop API" {
		t.Errorf("namespace root name %v", root["name"])
	}
}

func TestIDRange(t *testing.T) {
	d := newTest(t)
	res := d.gen.bySingular["product"]
	if res.size > 200 {
		t.Errorf("%d products: the catalogue should stay small", res.size)
	}
	last := d.gen.rowID(res, int64(res.size-1))
	for path, code := range map[string]int{
		fmt.Sprintf("/api/v2/products/%d", last):      200,
		fmt.Sprintf("/api/v2/products/%d", last+9):    404,
		"/api/v2/products/999999999":                  404,
		"/api/v2/products/9007199254740993":           404,
		fmt.Sprintf("/api/v2/products/?skip=%d", 900): 200,
	} {
		if r := do(t, d, "GET", path, "", nil); r.code != code {
			t.Errorf("%s: %d, want %d", path, r.code, code)
		}
	}
	for i := 0; i < res.size; i++ {
		if !d.gen.exists(res, d.gen.rowID(res, int64(i))) || d.gen.rowIndex(res, d.gen.rowID(res, int64(i))) != i {
			t.Fatalf("row %d does not round-trip", i)
		}
	}
}

func TestFieldValues(t *testing.T) {
	for _, tc := range []struct {
		name, title string
		validName   func(string) bool
	}{
		{"generic", "", func(name string) bool { return strings.Contains(name, " Example ") }},
		{"themed", "Duck Supply API", func(name string) bool { return strings.HasSuffix(name, " Duck") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := loadSpec(t)
			if tc.title != "" {
				spec["info"].(map[string]any)["title"] = tc.title
			}
			d, err := New(Options{Spec: spec, Secret: []byte("test-secret")})
			if err != nil {
				t.Fatal(err)
			}
			checkFieldValues(t, d, tc.validName)
		})
	}
}

func checkFieldValues(t *testing.T, d *Decoys, validName func(string) bool) {
	t.Helper()
	get := func(path string) any { return jsonOf(t, do(t, d, "GET", path, "", nil).body) }
	capital := regexp.MustCompile(`^[A-Z][a-z]+( [A-Z][a-z]+)*$`)
	for _, x := range get("/api/v2/products/?limit=100").([]any) {
		p := x.(map[string]any)
		for _, k := range []string{"color", "material", "size"} {
			if v, ok := p[k].(string); ok && !capital.MatchString(v) {
				t.Errorf("product %s %q is not capitalised vocabulary", k, v)
			}
		}
		name := p["name"].(string)
		if !validName(name) {
			t.Errorf("product name %q", name)
		}
		if img, ok := p["image_url"].(string); ok && img != "/static/products/"+slug(name)+".png" {
			t.Errorf("image %s for %q", img, name)
		}
	}
	// a product nested in an order is a product, not a person
	for i := 1; i <= 16; i++ {
		order := get(fmt.Sprintf("/api/v2/orders/%d", i)).(map[string]any)
		items, _ := order["items"].([]any)
		for _, it := range items {
			if name := it.(map[string]any)["product"].(map[string]any)["name"].(string); !validName(name) {
				t.Errorf("order %d product named %q", i, name)
			}
		}
		// one coherent place per address
		if phone, ok := order["shipping_phone"].(string); ok {
			var pl *place
			for j := range places {
				if places[j].city == order["shipping_city"] {
					pl = &places[j]
				}
			}
			if pl == nil || order["shipping_country"] != pl.country || !strings.HasPrefix(phone, pl.phone[:4]) {
				t.Errorf("order %d mixes places: %v %v %v", i, order["shipping_city"], order["shipping_country"], phone)
			}
		}
	}
	users := d.gen.users
	admins := 0
	for i := 0; i < 2000; i++ {
		if d.gen.item(users, d.gen.idAt(users, i))["role"] == "admin" {
			admins++
		}
	}
	if admins == 0 || admins > 40 {
		t.Errorf("%d admins in 2000 users", admins)
	}
	for _, x := range get("/api/v2/testimonials/?limit=60").([]any) {
		tm := x.(map[string]any)
		user, _ := tm["user"].(map[string]any)
		switch {
		case user != nil && (tm["guest_name"] != nil || tm["name"] != user["username"] || tm["user_id"] != user["id"]):
			t.Errorf("linked testimonial: %v", tm)
		case user == nil && (tm["user_id"] != nil || tm["guest_name"] == nil || tm["name"] != tm["guest_name"]):
			t.Errorf("guest testimonial: %v", tm)
		}
	}
}

// Sub-resources fit their parent: an order never has variants.
func TestSubResourceVocabulary(t *testing.T) {
	d := newScaled(t, loadSpec(t), "test-secret", 20)
	paths := map[string]bool{}
	for _, e := range d.Catalog() {
		paths[e.Path] = true
	}
	for _, p := range []string{"/api/v2/orders/{order_id}/variants", "/api/v2/orders/{order_id}/reviews", "/api/v2/testimonials/{testimonial_id}/inventory", "/api/v2/products/{product_id}/invoices", "/api/v2/products/{product_id}/shipments"} {
		if paths[p] {
			t.Errorf("%s does not fit its parent", p)
		}
	}
	for _, p := range []string{"/api/v2/orders/{order_id}/shipments", "/api/v2/products/{product_id}/reviews", "/api/v2/users/{user_uuid}/addresses", "/api/v2/testimonials/{testimonial_id}/replies"} {
		if !paths[p] {
			t.Errorf("missing %s", p)
		}
	}
	// an order's items sub-resource lists the items the order embeds
	order := jsonOf(t, do(t, d, "GET", "/api/v2/orders/5", "", nil).body).(map[string]any)
	items := jsonOf(t, do(t, d, "GET", "/api/v2/orders/5/items", "", nil).body).([]any)
	if fmt.Sprint(order["items"]) != fmt.Sprint(items) {
		t.Errorf("orders/5/items disagrees with orders/5")
	}
}

// An upstream whose lists are fastapi-pagination pages gets decoy pages.
func TestEnvelopeLists(t *testing.T) {
	var spec map[string]any
	if err := json.Unmarshal([]byte(`{"info":{"title":"Shop"},"paths":{
	"/api/v1/products/":{"get":{"parameters":[{"name":"page","in":"query","schema":{"type":"integer","minimum":1,"default":1}},{"name":"size","in":"query","schema":{"type":"integer","minimum":1,"maximum":100,"default":50}}],
		"responses":{"200":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/Page_Product_"}}}}}}},
	"/api/v1/products/{product_id}":{"get":{"parameters":[{"name":"product_id","in":"path","schema":{"type":"integer"}}],"responses":{"200":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/Product"}}}}}}}},
	"components":{"schemas":{
	"Product":{"type":"object","required":["id","name","price"],"properties":{"id":{"type":"integer"},"name":{"type":"string"},"price":{"type":"number"}}},
	"Page_Product_":{"type":"object","required":["items","total","page","size","pages"],"properties":{"items":{"type":"array","items":{"$ref":"#/components/schemas/Product"}},"total":{"type":"integer"},"page":{"type":"integer"},"size":{"type":"integer"},"pages":{"type":"integer"}}}}}}`), &spec); err != nil {
		t.Fatal(err)
	}
	d, err := New(Options{Spec: spec, Secret: []byte("s")})
	if err != nil {
		t.Fatal(err)
	}
	res := d.spec.resources[0]
	r := do(t, d, "GET", "/api/v2/products/?page=2&size=20", "", nil)
	body := jsonOf(t, r.body).(map[string]any)
	if r.code != 200 || len(body["items"].([]any)) != min(20, res.size-20) || body["total"] != float64(res.size) || body["page"] != 2.0 || body["size"] != 20.0 {
		t.Errorf("page: %d %s", r.code, truncate(string(r.body)))
	}
	if r := do(t, d, "GET", "/api/v2/products/?size=500", "", nil); r.code != 422 {
		t.Errorf("size=500: %d", r.code)
	}
	if keys := strings.Join(keysOf(t, r.body), ","); keys != "items,total,page,size,pages" {
		t.Errorf("envelope keys %s", keys)
	}
}
