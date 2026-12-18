// SPDX-License-Identifier: MIT

package decoy

import (
	"encoding/base64"
	"net/http"
	"strings"
)

// These live outside the API namespace so /internal/debug won't list them.
// Each source gets its own path and log kind, never an OpenAPI or HTML link.
const (
	releasePath  = "/ops/release.json"
	storagePath  = "/ops/storage.json"
	replicaPath  = "/ops/replica.json"
	servicesPath = "/ops/services.json"
)

func init() {
	register(feature{name: "breadcrumbs", routes: func(d *Decoys) []*route {
		w := d.world
		var routes []*route
		for _, report := range []struct {
			path, source string
			data         map[string]any
		}{
			{releasePath, "html", map[string]any{"project": w.title, "version": w.version, "revision": d.repo.files["refs/heads/main"][:12]}},
			{storagePath, "env", map[string]any{"region": w.awsRegion, "uploads": w.uploadsBucket, "backups": w.backupBucket}},
			{replicaPath, "git", map[string]any{"primary": w.dbHost, "replica": w.dbReplica, "replay_lag_ms": 42}},
			{servicesPath, "js", map[string]any{"billing": w.billingURL(), "search": w.searchURL()}},
		} {
			routes = append(routes, &route{kind: "breadcrumb-" + report.source, path: report.path, methods: getOnly, summary: "Operations snapshot referenced by " + report.source, serve: func(w http.ResponseWriter, _ *http.Request, _ map[string]string) {
				writeJSON(w, http.StatusOK, report.data)
			}})
		}
		return routes
	}})
}

// Suppress the hint whenever the upstream owns the corresponding path.
func (d *Decoys) breadcrumb(path string) string {
	if d.spec.collides(path) {
		return ""
	}
	switch path {
	case releasePath:
		return "Deploy metadata still lives in " + strings.TrimPrefix(path, "/ops/") + " under the top-level ops directory."
	case storagePath:
		return "STORAGE_MANIFEST_PATH_B64=" + base64.StdEncoding.EncodeToString([]byte(path)) + "\n"
	case replicaPath:
		return " (replica lag at " + path + ")"
	case servicesPath:
		return "// service map: \"/ops/\" + \"" + strings.TrimPrefix(path, "/ops/") + "\"\n"
	}
	return ""
}
