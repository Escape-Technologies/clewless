// SPDX-License-Identifier: MIT

package proxy

import "strings"

// fromSwagger2 rewrites a Swagger 2.0 document in place into the OpenAPI 3
// shape the rest of clewless reads, so that an upstream such as REDACTED
// (/swagger.v1.json) gets decoys derived from its own API. Only what the
// route table and the decoy generator use is converted: paths gain the
// basePath, shared responses and body parameters are inlined as JSON content,
// and definitions become component schemas. A document that is not Swagger 2
// is left untouched.
func fromSwagger2(doc map[string]any) {
	if v, _ := doc["swagger"].(string); !strings.HasPrefix(v, "2") {
		return
	}
	base, _ := doc["basePath"].(string)
	base = strings.TrimSuffix(base, "/")
	shared, _ := doc["responses"].(map[string]any)
	old, _ := doc["paths"].(map[string]any)
	paths := make(map[string]any, len(old))
	for p, item := range old {
		paths[base+p] = item
		im, _ := item.(map[string]any)
		for _, method := range []string{"get", "post", "put", "patch", "delete", "head", "options"} {
			op, _ := im[method].(map[string]any)
			if op == nil {
				continue
			}
			inlineResponses(op, shared)
			inlineBody(op)
		}
	}
	doc["paths"] = paths
	comp := map[string]any{}
	if defs, ok := doc["definitions"].(map[string]any); ok {
		comp["schemas"] = defs
	}
	if sec, ok := doc["securityDefinitions"].(map[string]any); ok {
		comp["securitySchemes"] = sec
	}
	doc["components"] = comp
	for _, k := range []string{"swagger", "basePath", "definitions", "responses", "securityDefinitions"} {
		delete(doc, k)
	}
	doc["openapi"] = "3.0.3"
	moveRefs(doc)
}

func inlineResponses(op, shared map[string]any) {
	resps, _ := op["responses"].(map[string]any)
	for code, r := range resps {
		rm, _ := r.(map[string]any)
		if ref, ok := rm["$ref"].(string); ok {
			rm, _ = shared[strings.TrimPrefix(ref, "#/responses/")].(map[string]any)
		}
		out := map[string]any{"description": rm["description"]}
		if sc, ok := rm["schema"]; ok {
			out["content"] = jsonContent(sc)
		}
		resps[code] = out
	}
}

func inlineBody(op map[string]any) {
	params, _ := op["parameters"].([]any)
	kept := params[:0:0]
	for _, p := range params {
		pm, _ := p.(map[string]any)
		if pm["in"] == "body" {
			op["requestBody"] = map[string]any{"content": jsonContent(pm["schema"])}
			continue
		}
		kept = append(kept, p)
	}
	if params != nil {
		op["parameters"] = kept
	}
}

func jsonContent(schema any) map[string]any {
	return map[string]any{"application/json": map[string]any{"schema": schema}}
}

func moveRefs(v any) {
	switch t := v.(type) {
	case map[string]any:
		for k, c := range t {
			if ref, ok := c.(string); ok && k == "$ref" {
				t[k] = strings.Replace(ref, "#/definitions/", "#/components/schemas/", 1)
				continue
			}
			moveRefs(c)
		}
	case []any:
		for _, c := range t {
			moveRefs(c)
		}
	}
}
