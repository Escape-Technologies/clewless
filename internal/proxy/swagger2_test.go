// SPDX-License-Identifier: MIT

package proxy

import (
	"encoding/json"
	"testing"
)

func TestFromSwagger2(t *testing.T) {
	var doc map[string]any
	src := `{"swagger":"2.0","basePath":"/api/v1",
	"paths":{"/repos/{owner}/{repo}/issues":{
		"get":{"responses":{"200":{"$ref":"#/responses/IssueList"}}},
		"post":{"parameters":[{"name":"owner","in":"path"},{"name":"body","in":"body","schema":{"$ref":"#/definitions/NewIssue"}}],
			"responses":{"201":{"description":"ok","schema":{"$ref":"#/definitions/Issue"}}}}}},
	"responses":{"IssueList":{"description":"list","schema":{"type":"array","items":{"$ref":"#/definitions/Issue"}}}},
	"definitions":{"Issue":{"type":"object","properties":{"id":{"type":"integer"}}},"NewIssue":{"type":"object"}}}`
	if err := json.Unmarshal([]byte(src), &doc); err != nil {
		t.Fatal(err)
	}
	fromSwagger2(doc)
	out, _ := json.Marshal(doc)
	var got struct {
		Paths map[string]map[string]struct {
			Parameters  []any
			RequestBody struct {
				Content map[string]struct{ Schema map[string]any }
			}
			Responses map[string]struct {
				Content map[string]struct{ Schema map[string]any }
			}
		}
		Components struct{ Schemas map[string]any }
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	item, ok := got.Paths["/api/v1/repos/{owner}/{repo}/issues"]
	if !ok {
		t.Fatalf("basePath not applied: %s", out)
	}
	items, _ := item["get"].Responses["200"].Content["application/json"].Schema["items"].(map[string]any)
	if items["$ref"] != "#/components/schemas/Issue" {
		t.Errorf("shared response not inlined: %s", out)
	}
	post := item["post"]
	if post.RequestBody.Content["application/json"].Schema["$ref"] != "#/components/schemas/NewIssue" || len(post.Parameters) != 1 {
		t.Errorf("body parameter not moved: %s", out)
	}
	if post.Responses["201"].Content["application/json"].Schema["$ref"] != "#/components/schemas/Issue" {
		t.Errorf("inline response schema not converted: %s", out)
	}
	if _, ok := got.Components.Schemas["Issue"]; !ok {
		t.Errorf("definitions not moved: %s", out)
	}
	if routes := newRoutes(doc, nil, nil); !routes.isAPI("/api/v1/repos/a/b/issues") {
		t.Error("converted path is not treated as a real API route")
	}
}
