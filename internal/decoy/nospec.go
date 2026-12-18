// SPDX-License-Identifier: MIT

package decoy

import "net/http"

// Without a real spec the decoy publishes its own /openapi.json (api.go);
// FastAPI serves the documentation pages next to it, so the decoy does too.
// They describe decoy operations only, never routes learned from the upstream.
func init() {
	register(feature{name: "api-docs", routes: func(d *Decoys) []*route {
		if len(d.spec.paths) > 0 {
			return nil
		}
		title := d.world.title
		swagger := `<!DOCTYPE html>
<html>
<head>
<link type="text/css" rel="stylesheet" href="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui.css">
<link rel="shortcut icon" href="https://fastapi.tiangolo.com/img/favicon.png">
<title>` + title + ` - Swagger UI</title>
</head>
<body>
<div id="swagger-ui">
</div>
<script src="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui-bundle.js"></script>
<!-- ` + "`SwaggerUIBundle` is now available on the page" + ` -->
<script>
const ui = SwaggerUIBundle({
    url: '/openapi.json',
    "dom_id": "#swagger-ui",
"layout": "BaseLayout",
"deepLinking": true,
"showExtensions": true,
"showCommonExtensions": true,
oauth2RedirectUrl: window.location.origin + '/docs/oauth2-redirect',
    presets: [
        SwaggerUIBundle.presets.apis,
        SwaggerUIBundle.SwaggerUIStandalonePreset
        ],
    })
</script>
</body>
</html>
`
		redoc := `<!DOCTYPE html>
<html>
<head>
<title>` + title + ` - ReDoc</title>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1">
<link href="https://fonts.googleapis.com/css?family=Montserrat:300,400,700|Roboto:300,400,700" rel="stylesheet">
<link rel="shortcut icon" href="https://fastapi.tiangolo.com/img/favicon.png">
<style>
  body {
    margin: 0;
    padding: 0;
  }
</style>
</head>
<body>
<noscript>
    ReDoc requires Javascript to function. Please enable it to browse the documentation.
</noscript>
<redoc spec-url="/openapi.json"></redoc>
<script src="https://cdn.jsdelivr.net/npm/redoc@next/bundles/redoc.standalone.js"> </script>
</body>
</html>
`
		page := func(body string) func(http.ResponseWriter, *http.Request, map[string]string) {
			return func(w http.ResponseWriter, _ *http.Request, _ map[string]string) {
				writeRaw(w, http.StatusOK, "text/html; charset=utf-8", []byte(body))
			}
		}
		return []*route{
			{kind: "openapi", path: "/docs", methods: getOnly, summary: "Swagger UI for the decoy OpenAPI document", serve: page(swagger)},
			{kind: "openapi", path: "/redoc", methods: getOnly, summary: "ReDoc for the decoy OpenAPI document", serve: page(redoc)},
		}
	}})
}
