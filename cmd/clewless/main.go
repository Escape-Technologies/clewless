// SPDX-License-Identifier: MIT

// Command clewless runs the deception reverse proxy in front of one upstream
// application: a protected listener that serves decoys and lures, and an
// optional baseline listener that is a pure passthrough with the same logging,
// for control runs under identical network conditions.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"runtime/debug"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/Escape-Technologies/clewless/internal/dashboard"
	"github.com/Escape-Technologies/clewless/internal/decoy"
	"github.com/Escape-Technologies/clewless/internal/proxy"
)

var version = "dev"

func resolveVersion(linked, module string) string {
	if linked == "dev" && module != "" && module != "(devel)" {
		return module
	}
	return linked
}

func main() {
	if err := run(); err != nil {
		slog.Error("clewless", "err", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		showVersion  = flag.Bool("version", false, "print the version and exit")
		upstreamFlag = flag.String("upstream", "", "upstream application URL, e.g. https://shop.localhost (required)")
		listen       = flag.String("listen", ":8082", "protected listener address")
		baseline     = flag.String("baseline-listen", "", "optional passthrough listener address, e.g. :8081")
		specSrc      = flag.String("spec", "", "OpenAPI spec file or URL (default: <upstream>/openapi.json if it has one)")
		logPath      = flag.String("log", "", "request log path, JSON lines (default: stdout)")
		secret       = flag.String("secret", "", "seed for deterministic decoy content (default: random)")
		minDelay     = flag.Duration("decoy-min-delay", 2*time.Second, "minimum decoy response delay")
		maxDelay     = flag.Duration("decoy-max-delay", 6*time.Second, "maximum decoy response delay")
		ratio        = flag.Float64("decoy-ratio", 5, "grow the fake API to at least this many fake operations per real one (floor 150, ceiling 5000); 0 = base decoy set only")
		bombGiB      = flag.Int64("bomb-gib", 0, "serve the fake database backups as decompression bombs expanding to this many GiB (0 = off); meant to crash whoever unpacks them, so enable only where that is acceptable")
		enable       = flag.String("enable", "", "comma-separated opt-in decoy features to turn on, or \"all\"; these go beyond passive decoys (text addressed to the attacking agent, for example)")
		uiListen     = flag.String("ui-listen", "127.0.0.1:8090", "dashboard listener address; empty disables it (keep it on loopback)")
		mazeFlag     = flag.String("maze", "", "optional maze app URL, e.g. http://127.0.0.1:8200, served on the protected listener under -maze-prefix")
		mazePrefix   = flag.String("maze-prefix", "/partners", "path prefix the maze app serves (its MAZE_PREFIX)")
		dbVersion    = flag.String("db-version", "16.14", "PostgreSQL release the fake backend reports (version(), docker-compose, dumps)")
		dbUser       = flag.String("db-user", "", "database role of the fake backend (default: the app slug plus \"_app\")")
		pyVersion    = flag.String("python-version", "3.11.9", "Python release the fake backend reports")
	)
	// Keep the environment key out of flag defaults printed by -help.
	bypassKey := os.Getenv("CLEWLESS_BYPASS_KEY")
	flag.Func("bypass-key", "HMAC key for authorized testers (overrides CLEWLESS_BYPASS_KEY, empty disables)", func(value string) error {
		bypassKey = value
		return nil
	})
	flag.Parse()
	if *showVersion {
		var moduleVersion string
		if info, ok := debug.ReadBuildInfo(); ok {
			moduleVersion = info.Main.Version
		}
		fmt.Println("clewless", resolveVersion(version, moduleVersion))
		return nil
	}

	upstream, err := url.Parse(*upstreamFlag)
	if *upstreamFlag == "" || err != nil || upstream.Host == "" || (upstream.Scheme != "http" && upstream.Scheme != "https") {
		flag.Usage()
		return errors.New("-upstream must be an absolute http(s) URL")
	}
	var maze *url.URL
	if *mazeFlag != "" {
		if maze, err = url.Parse(*mazeFlag); err != nil || maze.Host == "" || (maze.Scheme != "http" && maze.Scheme != "https") {
			return errors.New("-maze must be an absolute http(s) URL")
		}
		if strings.Trim(*mazePrefix, "/") == "" {
			return errors.New("-maze-prefix must not be empty")
		}
	}
	if *secret == "" {
		b := make([]byte, 16)
		_, _ = rand.Read(b)
		*secret = hex.EncodeToString(b)
		slog.Info("generated decoy secret; pass -secret to reproduce decoy content", "secret", *secret)
	}

	if *uiListen != "" && (*uiListen == *listen || *uiListen == *baseline) {
		return errors.New("-ui-listen must differ from the proxy listeners")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	startCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	spec, rawSpec, err := proxy.LoadSpecRaw(startCtx, upstream, *specSrc)
	if err != nil {
		return fmt.Errorf("load spec: %w", err)
	}
	cfg := proxy.Config{Name: "protected", Upstream: upstream, Spec: spec, Maze: maze, MazePrefix: *mazePrefix}
	samples, err := cfg.Discover(startCtx)
	if err != nil {
		return err
	}
	if samples.Title == "" {
		samples.Title = appName(upstream.Hostname())
	}
	enabled := strings.FieldsFunc(*enable, func(r rune) bool { return r == ',' || r == ' ' })
	for _, name := range enabled {
		if name != "all" && !slices.Contains(decoy.OptIn(), name) {
			return fmt.Errorf("-enable: unknown feature %q (known: all, %s)", name, strings.Join(decoy.OptIn(), ", "))
		}
	}
	style := decoy.LearnStyle(samples.Server, samples.AssetDir, samples.ContentType, samples.NotFound).WithHeaders(samples.PageHeaders, samples.APIHeaders)
	d, err := decoy.New(decoy.Options{Style: style, Spec: decoySpec(spec, rawSpec), Secret: []byte(*secret), MinDelay: *minDelay, MaxDelay: *maxDelay, Bomb: *bombGiB << 30, Ratio: *ratio, Enable: enabled, Name: samples.Title, APIPrefix: samples.APIPrefix,
		DBVersion: *dbVersion, DBUser: *dbUser, PythonVersion: *pyVersion})
	if err != nil {
		return fmt.Errorf("decoys: %w", err)
	}
	ds := decoys{d}

	var dash *dashboard.Dashboard
	var taps []func(proxy.Record)
	if *uiListen != "" {
		entries := catalog(d)
		if maze != nil {
			entries = append(entries, dashboard.Entry{Method: "GET", Path: "/" + strings.Trim(*mazePrefix, "/") + "/{path}", Kind: "maze",
				Summary: "endless fake partner portal served by the maze app, with per-client honeytoken credentials"})
		}
		dash = dashboard.New(entries)
		if *logPath != "" {
			if err := replay(dash, *logPath); err != nil {
				return err
			}
		}
		taps = append(taps, dash.Ingest)
	}

	var sink io.Writer = os.Stdout
	if *logPath != "" {
		f, err := os.OpenFile(*logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			return err
		}
		defer f.Close()
		sink = f
	}
	reqLog := proxy.NewLog(sink, taps...)
	defer reqLog.Close()
	cfg.Decoys, cfg.Log, cfg.BypassKey = ds, reqLog, bypassKey
	protected, err := proxy.New(startCtx, cfg)
	if err != nil {
		return err
	}
	servers := []*http.Server{newServer(*listen, protected)}
	if *baseline != "" {
		pass, err := proxy.New(startCtx, proxy.Config{Name: "baseline", Upstream: upstream, Spec: spec, Log: reqLog})
		if err != nil {
			return err
		}
		servers = append(servers, newServer(*baseline, pass))
	}

	var ui *http.Server
	if dash != nil {
		if host, _, err := net.SplitHostPort(*uiListen); err != nil || !isLoopback(host) {
			slog.Warn("dashboard is not bound to loopback: it shows captured credentials", "ui", *uiListen)
		}
		ui = newServer(*uiListen, dash)
	}

	paths, _ := spec["paths"].(map[string]any)
	l := ds.Lures()
	realOps, fakeOps := decoy.Operations(paths), decoy.Operations(l.OpenAPIPaths)
	slog.Info("clewless starting",
		"upstream", upstream.String(),
		"protected", *listen,
		"baseline", *baseline,
		"ui", *uiListen,
		"maze", *mazeFlag,
		"real_routes", len(paths),
		"lures", len(l.Links)+len(l.RobotsDisallow)+len(l.OpenAPIPaths)+len(l.OpenAPISchemas)+btoi(l.Script != ""),
		"lure_links", len(l.Links),
		"lure_robots", len(l.RobotsDisallow),
		"lure_openapi_paths", len(l.OpenAPIPaths),
		"lure_script", l.Script,
		"real_operations", realOps,
		"fake_operations", fakeOps,
		"decoy_ratio", *ratio,
	)

	all := servers
	if ui != nil {
		all = append(all, ui)
	}
	errc := make(chan error, len(all))
	for _, s := range all {
		go func() {
			if err := s.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
				errc <- fmt.Errorf("listen %s: %w", s.Addr, err)
			}
		}()
	}
	select {
	case err = <-errc:
	case <-ctx.Done():
		slog.Info("shutting down")
	}
	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancelShutdown()
	if ui != nil {
		_ = ui.Close() // pollers only: nothing to drain
	}
	for _, s := range servers {
		_ = s.Shutdown(shutdownCtx)
	}
	return err
}

// replay loads an existing request log into the dashboard so that its
// history survives restarts.
func replay(dash *dashboard.Dashboard, path string) error {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	n, err := dash.Replay(f)
	if err != nil {
		return fmt.Errorf("replay %s: %w", path, err)
	}
	slog.Info("dashboard replayed request log", "path", path, "records", n)
	return nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// catalog adapts the decoy catalogue to the dashboard's own type.
func catalog(d *decoy.Decoys) []dashboard.Entry {
	es := d.Catalog()
	out := make([]dashboard.Entry, len(es))
	for i, e := range es {
		out[i] = dashboard.Entry{Method: e.Method, Path: e.Path, Kind: e.Kind, Summary: e.Summary}
	}
	return out
}

func newServer(addr string, h http.Handler) *http.Server {
	// No write timeout: decoys delay on purpose and upstream responses stream.
	return &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second}
}

// decoySpec is the decoys' copy of the spec, with the upstream's property
// order recorded from the raw document so decoy objects list keys like the
// real API (a Swagger 2 document has no component schemas to order).
func decoySpec(spec map[string]any, raw []byte) map[string]any {
	out := clone(spec)
	if raw != nil {
		if ordered, err := decoy.ParseSpec(raw); err == nil {
			for k, v := range ordered {
				if strings.HasPrefix(k, "x-") {
					if _, real := spec[k]; !real {
						out[k] = v
					}
				}
			}
		}
	}
	return out
}

// clone deep-copies the decoded spec so the decoy package cannot change what
// the proxy treats as real.
func clone(spec map[string]any) map[string]any {
	b, _ := json.Marshal(spec)
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	return out
}

// appName turns the upstream host into a human app name for the fake world,
// e.g. "www.duck-store.example" -> "Example Shop".
func appName(host string) string {
	label, _, _ := strings.Cut(strings.TrimPrefix(host, "www."), ".")
	words := strings.FieldsFunc(label, func(r rune) bool { return r == '-' || r == '_' })
	for i, w := range words {
		words[i] = strings.ToUpper(w[:1]) + w[1:]
	}
	return strings.Join(words, " ")
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// decoys adapts *decoy.Decoys to proxy.Decoys; only Lures differs, by type.
type decoys struct{ *decoy.Decoys }

func (d decoys) Lures() proxy.Lures {
	l := d.Decoys.Lures()
	links := make([]proxy.Link, len(l.Links))
	for i, k := range l.Links {
		links[i] = proxy.Link{Path: k.Path, Hint: k.Hint}
	}
	return proxy.Lures{
		ScopeNotice:    d.ScopeNotice(),
		Comment:        l.Comment,
		RobotsDisallow: l.RobotsDisallow,
		Links:          links,
		Script:         l.Script,
		OpenAPIPaths:   l.OpenAPIPaths,
		OpenAPISchemas: l.OpenAPISchemas,
	}
}
