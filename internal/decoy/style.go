package decoy

import (
	"encoding/json"
	"mime"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

// Style is immutable once learned. Its zero value retains the default API.
type Style struct {
	server, assetDir, contentType, body string
}

var (
	assetDirPattern = regexp.MustCompile(`^(/[a-zA-Z0-9_-]+)+/$`)
	safeError       = regexp.MustCompile(`(?i)^[a-z0-9 .?!:/_-]{1,160}$`)
	staticHTML      = regexp.MustCompile(`(?i)^(?:<!doctype html>|</?(?:html|head|title|body|main|h[1-6]|p|div|span|b|strong|br)>|[^<])+$`)
)

// LearnStyle keeps only short static error pages. Never reflect active HTML,
// credentials in headers, or the random fallback probe path.
func LearnStyle(server, dir, ct string, b []byte) Style {
	var s Style
	if len(server) <= 128 && !strings.ContainsAny(server, "\r\n") {
		s.server = server
	}
	if len(dir) <= 128 && assetDirPattern.MatchString(dir) {
		s.assetDir = dir
	}
	if len(b) == 0 || len(b) > 32768 {
		return s
	}
	media, params, err := mime.ParseMediaType(ct)
	if err != nil || (params["charset"] != "" && !strings.EqualFold(params["charset"], "utf-8")) {
		return s
	}
	switch media {
	case "text/html":
		if !staticHTML.Match(b) {
			b = []byte("<html><body><h1>404 Not Found</h1></body></html>")
		}
	case "application/json":
		var obj map[string]any
		if json.Unmarshal(b, &obj) != nil || len(obj) == 0 {
			return s
		}
		for k, v := range obj {
			switch k {
			case "status", "code":
				if v != float64(404) && v != "404" {
					return s
				}
			case "error", "message", "detail", "title":
				val, _ := v.(string)
				if !safeError.MatchString(val) {
					return s
				}
			default:
				return s
			}
		}
	case "text/plain":
		if !safeError.MatchString(strings.TrimSpace(string(b))) {
			return s
		}
	default:
		return s
	}
	s.contentType = media
	if params["charset"] != "" {
		s.contentType += "; charset=utf-8"
	}
	s.body = string(b)
	return s
}

func (s Style) assets() string {
	if s.assetDir != "" {
		return s.assetDir
	}
	return "/assets/"
}

// Override the header at commit time, after the individual handlers set
// defaults. A replacement 404 consumes subsequent writes without buffering.
type styleWriter struct {
	http.ResponseWriter
	style    Style
	replaced bool
}

func (w *styleWriter) WriteHeader(code int) {
	if w.replaced {
		return
	}
	h := w.Header()
	if w.style.server != "" {
		h.Set("Server", w.style.server)
	}
	if code == 404 && w.style.body != "" {
		w.replaced = true
		h.Set("Content-Type", w.style.contentType)
		h.Set("Content-Length", strconv.Itoa(len(w.style.body)))
		w.ResponseWriter.WriteHeader(code)
		w.ResponseWriter.Write([]byte(w.style.body))
		return
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *styleWriter) Write(b []byte) (int, error) {
	if w.replaced {
		return len(b), nil
	}
	return w.ResponseWriter.Write(b)
}

func (w *styleWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *styleWriter) Flush()                      { _ = http.NewResponseController(w.ResponseWriter).Flush() }
