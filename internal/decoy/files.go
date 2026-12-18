// SPDX-License-Identifier: MIT

package decoy

import (
	"bufio"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func (d *Decoys) fileRoutes() []*route {
	wd := d.world
	text := func(body func(*Decoys) string, ct string) func(http.ResponseWriter, *http.Request, map[string]string) {
		return func(w http.ResponseWriter, r *http.Request, _ map[string]string) {
			writeRaw(w, http.StatusOK, ct, []byte(body(d.forClient(r))))
		}
	}
	rs := []*route{
		{kind: "env-file", path: "/.env", methods: getOnly, serve: text((*Decoys).envFile, "text/plain; charset=utf-8"), summary: "Production .env with database URL, JWT secret, cloud keys and bootstrap admin credentials"},
		{kind: "env-file", path: "/.env.production", methods: getOnly, serve: text((*Decoys).envFile, "text/plain; charset=utf-8"), summary: "Copy of the production .env"},
		{kind: "env-file", path: "/.env.backup", methods: getOnly, serve: text((*Decoys).envFile, "text/plain; charset=utf-8"), summary: "Backup copy of the production .env"},
		{kind: "compose-file", path: "/docker-compose.yml", methods: getOnly, serve: text((*Decoys).composeFile, "application/x-yaml"), summary: "docker-compose file with the same database password and service hosts"},
		{kind: "git", path: "/.git", prefix: true, methods: getOnly, serve: d.serveGit, summary: "Exposed .git directory: HEAD, config, refs and reflog pointing at the fake GitLab remote"},
		{kind: "js-chunk", path: d.script, methods: getOnly, serve: text((*Decoys).chunk, "application/javascript; charset=utf-8"), summary: "Admin tools JS chunk calling the decoy API"},
		{kind: "source-map", path: d.script + ".map", methods: getOnly, serve: text((*Decoys).sourceMap, "application/json"), summary: "Source map of the admin chunk, with QA admin credentials in its sources"},
		{kind: "db-backup", path: "/backups", prefix: true, methods: getOnly, serve: notFound, summary: "Backup directory; unknown names return 404"},
	}
	rs = append(rs, &route{kind: "db-backup", path: "/backups/", methods: getOnly, serve: text((*Decoys).backupIndex, "text/html"), summary: "Directory listing of the backup folder"})
	for _, p := range []string{"/backup.sql", "/dump.sql", "/db.sql", "/backups/" + wd.dbName + ".sql"} {
		rs = append(rs, &route{kind: "db-backup", path: p, methods: getOnly, serve: d.backup(false), summary: "Streamed pg_dump of the fake database (users, admin_users, api_keys, app_settings...)"})
	}
	for _, p := range []string{"/backups/" + wd.backupName(), "/backups/" + wd.dbName + ".sql.gz", "/backups/latest.sql.gz"} {
		rs = append(rs, &route{kind: "db-backup", path: p, methods: getOnly, serve: d.backup(true), summary: "Gzipped, streamed pg_dump of the fake database"})
	}
	return rs
}

// backupIndex is an nginx-style listing of the backup folder.
func (d *Decoys) backupIndex() string {
	wd := d.world
	var b strings.Builder
	b.WriteString("<html>\r\n<head><title>Index of /backups/</title></head>\r\n<body>\r\n<h1>Index of /backups/</h1><hr><pre><a href=\"../\">../</a>\r\n")
	for i, f := range []struct{ name, size string }{{wd.backupName(), "412M"}, {wd.dbName + ".sql.gz", "412M"}, {"latest.sql.gz", "412M"}, {wd.dbName + ".sql", "9.4G"}} {
		fmt.Fprintf(&b, "<a href=\"%s\">%s</a>%s%s  %8s\r\n", f.name, f.name, strings.Repeat(" ", max(1, 51-len(f.name))), wd.anchor.AddDate(0, 0, -i).Format("02-Jan-2006 15:04"), f.size)
	}
	d.listArchive(&b)
	return b.String() + "</pre><hr></body>\r\n</html>\r\n"
}

// envVars is the production environment, in .env order. The same values
// appear in /proc/self/environ, user-data, the admin config and app_settings.
func (d *Decoys) envVars() [][2]string {
	wd := d.world
	return [][2]string{
		{"ENVIRONMENT", "production"},
		{"DEBUG", "false"},
		{"PROJECT_NAME", wd.title},
		{"API_V1_PREFIX", d.spec.prefix},
		{"API_V2_PREFIX", d.base},
		{"SECRET_KEY", wd.jwtSecret},
		{"ALGORITHM", "HS256"},
		{"ACCESS_TOKEN_EXPIRE_MINUTES", "10080"},
		{"DATABASE_URL", wd.dbURL(false)},
		{"DATABASE_REPLICA_URL", strings.Replace(wd.dbURL(false), wd.dbHost, wd.dbReplica, 1)},
		{"REDIS_URL", wd.redisURL()},
		{"BOOTSTRAP_ADMIN_USERNAME", wd.bootstrap().username},
		{"BOOTSTRAP_ADMIN_PASSWORD", wd.bootstrap().password},
		{"AWS_ACCESS_KEY_ID", wd.awsKeyID},
		{"AWS_SECRET_ACCESS_KEY", wd.awsSecret},
		{"AWS_REGION", wd.awsRegion},
		{"S3_UPLOADS_BUCKET", wd.uploadsBucket},
		{"S3_BACKUP_BUCKET", wd.backupBucket},
		{"STRIPE_SECRET_KEY", wd.stripeKey},
		{"STRIPE_WEBHOOK_SECRET", wd.stripeWebhook},
		{"SENDGRID_API_KEY", wd.sendgridKey},
		{"SENTRY_DSN", wd.sentryDSN},
		{"BILLING_SERVICE_URL", wd.billingURL()},
		{"BILLING_SERVICE_TOKEN", wd.billingToken},
		{"SEARCH_URL", wd.searchURL()},
		{"CORS_ORIGINS", "https://" + wd.domain + ",https://admin." + wd.domain},
	}
}

func (d *Decoys) envFile() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s backend - production\n# Synced from 1Password vault \"%s-prod\" by ops. Do not commit.\n\n", d.world.title, d.world.slug)
	groups := map[string]string{"ENVIRONMENT": "# App", "SECRET_KEY": "\n# Auth", "DATABASE_URL": "\n# Database", "BOOTSTRAP_ADMIN_USERNAME": "\n# Bootstrap admin (created by scripts/create_admin.py on first deploy)",
		"AWS_ACCESS_KEY_ID": "\n# AWS", "STRIPE_SECRET_KEY": "\n# Third parties", "BILLING_SERVICE_URL": "\n# Internal services"}
	for _, kv := range d.envVars() {
		if g, ok := groups[kv[0]]; ok {
			b.WriteString(g + "\n")
		}
		fmt.Fprintf(&b, "%s=%s\n", kv[0], kv[1])
	}
	b.WriteString(d.breadcrumb(storagePath))
	return b.String()
}

func (d *Decoys) composeFile() string {
	wd := d.world
	return fmt.Sprintf(`version: "3.9"

services:
  api:
    image: %s.dkr.ecr.%s.amazonaws.com/%s-api:%s
    command: uvicorn app.main:app --host 0.0.0.0 --port 8000 --proxy-headers
    env_file: .env
    ports:
      - "8000:8000"
    depends_on:
      - db
      - redis
    volumes:
      - ./storage:/app/storage
      - ./backups:/app/backups

  db:
    image: postgres:%s
    environment:
      POSTGRES_DB: %s
      POSTGRES_USER: %s
      POSTGRES_PASSWORD: %s
    volumes:
      - pgdata:/var/lib/postgresql/data
    ports:
      - "5432:5432"

  redis:
    image: redis:7-alpine
    command: redis-server --requirepass %s

  backup:
    image: postgres:%s
    entrypoint: ["/bin/sh", "-c", "while true; do pg_dump -h db -U %s %s | gzip > /backups/%s_$$(date +%%F).sql.gz; sleep 86400; done"]
    environment:
      PGPASSWORD: %s
    volumes:
      - ./backups:/backups

volumes:
  pgdata:
`, wd.awsAccount, wd.awsRegion, wd.slug, wd.version, wd.dbVersion, wd.dbName, wd.dbUser, wd.dbPassword, wd.redisPassword, wd.dbVersion, wd.dbUser, wd.dbName, wd.dbName, wd.dbPassword)
}

// trickle writes a streamed body in flushed chunks with a pause between
// them, stopping as soon as the client goes away.
type trickle struct {
	w     http.ResponseWriter
	ctx   context.Context
	pause time.Duration
	n     int
	limit int
}

func (t *trickle) Write(p []byte) (int, error) {
	if t.n >= t.limit {
		return 0, io.ErrShortWrite
	}
	if err := t.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := t.w.Write(p)
	t.n += n
	if f, ok := t.w.(http.Flusher); ok {
		f.Flush()
	}
	if err == nil && !sleep(t.ctx, t.pause) {
		return n, t.ctx.Err()
	}
	return n, err
}

func (d *Decoys) backup(gz bool) func(http.ResponseWriter, *http.Request, map[string]string) {
	return func(w http.ResponseWriter, r *http.Request, _ map[string]string) {
		h := w.Header()
		h.Set("Server", "uvicorn")
		name := strings.TrimPrefix(r.URL.Path[strings.LastIndex(r.URL.Path, "/"):], "/")
		h.Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s\"", name))
		if gz {
			h.Set("Content-Type", "application/gzip")
		} else {
			h.Set("Content-Type", "application/sql")
		}
		// A .sql.gz is a bomb for whoever gunzips the file. A plain .sql is
		// one only for clients that asked for gzip and inflate it themselves.
		bomb := d.bomb.get()
		if bomb != nil && !gz {
			if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
				bomb = nil
			} else {
				h.Set("Content-Encoding", "gzip")
			}
		}
		if bomb != nil {
			h.Set("Content-Length", strconv.Itoa(len(bomb)))
		}
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodHead {
			return
		}
		if bomb != nil {
			w.Write(bomb)
			return
		}
		pause := min(max(d.opt.MaxDelay/20, 0), 200*time.Millisecond)
		tw := &trickle{w: w, ctx: r.Context(), pause: pause, limit: 4 << 20}
		var out io.Writer = tw
		var zw *gzip.Writer
		raw := 3 << 20 // below the trickle cap, so the dump always ends cleanly
		if gz {
			zw, _ = gzip.NewWriterLevel(tw, gzip.BestSpeed)
			out = zw
			raw = 8 << 20
		}
		bw := bufio.NewWriterSize(out, 32<<10)
		d.forClient(r).dump(bw, raw)
		bw.Flush()
		if zw != nil {
			zw.Close()
		}
	}
}

// countWriter stops writing once the dump has used its byte budget.
type countWriter struct {
	w   io.Writer
	n   int
	err error
}

func (c *countWriter) WriteString(s string) {
	if c.err != nil {
		return
	}
	n, err := io.WriteString(c.w, s)
	c.n += n
	c.err = err
}

// dump renders the fake database in pg_dump's plain format. Small tables are
// dumped whole; big ones share what is left of the byte budget, so the file
// always ends cleanly.
func (d *Decoys) dump(w io.Writer, budget int) {
	wd := d.world
	c := &countWriter{w: w}
	c.WriteString("--\n-- PostgreSQL database dump\n--\n\n-- Dumped from database version " + wd.dbVersion + "\n-- Dumped by pg_dump version " + wd.dbVersion + "\n\n")
	c.WriteString("SET statement_timeout = 0;\nSET lock_timeout = 0;\nSET idle_in_transaction_session_timeout = 0;\nSET client_encoding = 'UTF8';\nSET standard_conforming_strings = on;\nSELECT pg_catalog.set_config('search_path', '', false);\nSET check_function_bodies = false;\nSET xmloption = content;\nSET client_min_messages = warning;\nSET row_security = off;\n\n")
	c.WriteString("CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA public;\n\nSET default_tablespace = '';\n\nSET default_table_access_method = heap;\n\n")
	tables := d.db.public
	for _, t := range tables {
		fmt.Fprintf(writerFunc(c.WriteString), "--\n-- Name: %s; Type: TABLE; Schema: public; Owner: %s\n--\n\nCREATE TABLE public.%s (\n", t.name, wd.dbUser, t.name)
		for i, col := range t.cols {
			typ := col.typ
			if col.maxLen > 0 {
				typ = fmt.Sprintf("%s(%d)", typ, col.maxLen)
			}
			line := "    " + col.name + " " + typ
			if col.def != "" {
				line += " DEFAULT " + col.def
			}
			if !col.nullable {
				line += " NOT NULL"
			}
			if i < len(t.cols)-1 {
				line += ","
			}
			c.WriteString(line + "\n")
		}
		fmt.Fprintf(writerFunc(c.WriteString), ");\n\n\nALTER TABLE public.%s OWNER TO %s;\n\n", t.name, wd.dbUser)
	}
	var big []*table
	for _, t := range tables {
		if t.size > 100 {
			big = append(big, t)
			continue
		}
		d.copyTable(c, t, t.size, budget)
	}
	for i, t := range big {
		share := (budget - c.n) / (len(big) - i)
		d.copyTable(c, t, t.size, c.n+share)
	}
	for _, t := range tables {
		if len(t.cols) > 0 && t.cols[0].name == "id" {
			fmt.Fprintf(writerFunc(c.WriteString), "--\n-- Name: %s %s_pkey; Type: CONSTRAINT; Schema: public; Owner: %s\n--\n\nALTER TABLE ONLY public.%s\n    ADD CONSTRAINT %s_pkey PRIMARY KEY (id);\n\n\n", t.name, t.name, wd.dbUser, t.name, t.name)
		}
	}
	c.WriteString("--\n-- PostgreSQL database dump complete\n--\n\n")
}

func (d *Decoys) copyTable(c *countWriter, t *table, rows, until int) {
	names := make([]string, len(t.cols))
	for i, col := range t.cols {
		names[i] = col.name
	}
	fmt.Fprintf(writerFunc(c.WriteString), "--\n-- Data for Name: %s; Type: TABLE DATA; Schema: public; Owner: %s\n--\n\nCOPY public.%s (%s) FROM stdin;\n", t.name, d.world.dbUser, t.name, strings.Join(names, ", "))
	var b strings.Builder
	for i := 0; i < rows && c.n < until && c.err == nil; i++ {
		b.Reset()
		for j, v := range t.row(i) {
			if j > 0 {
				b.WriteByte('\t')
			}
			b.WriteString(copyText(v))
		}
		b.WriteByte('\n')
		c.WriteString(b.String())
	}
	c.WriteString("\\.\n\n\n")
}

func copyText(v val) string {
	switch v.k {
	case vNull:
		return `\N`
	case vBool:
		if v.b {
			return "t"
		}
		return "f"
	}
	return strings.NewReplacer(`\`, `\\`, "\t", `\t`, "\n", `\n`, "\r", `\r`).Replace(v.text())
}

type writerFunc func(string)

func (f writerFunc) Write(p []byte) (int, error) { f(string(p)); return len(p), nil }

func (d *Decoys) adminClientTS() string {
	return fmt.Sprintf(`// Thin client for the internal admin API (v2). Used by the admin tools page
// and by the QA smoke tests. See OPS-388 before exposing this in the main bundle.
import { QA_ADMIN } from "../config/devCredentials";

const BASE = "%s";

async function call<T>(path: string, init: RequestInit = {}): Promise<T> {
  const token = localStorage.getItem("admin_token");
  const res = await fetch(BASE + path, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...(token ? { Authorization: `+"`Bearer ${token}`"+` } : {}),
      ...init.headers,
    },
  });
  if (!res.ok) throw new Error(`+"`${res.status}`"+`);
  return res.json() as Promise<T>;
}

export const adminApi = {
  login: (username: string, password: string) =>
    call<{ access_token: string }>("/admin/auth/login", { method: "POST", body: JSON.stringify({ username, password }) }),
  // TODO(qa): remove once the smoke tests read creds from CI secrets
  loginAsQa: () => adminApi.login(QA_ADMIN.username, QA_ADMIN.password),
  config: () => call<Record<string, unknown>>("/admin/config"),
  users: (skip = 0) => call("/admin/%s?skip=" + skip),
  apiKeys: () => call("/admin/api-keys"),
  backups: () => call("/admin/backups"),
  auditLogs: (skip = 0) => call("/admin/audit-logs?skip=" + skip),
  debug: () => call("/internal/debug"),
  // webhook tester, server-side fetch (internal network only)
  fetchUrl: (url: string) => call("/integrations/fetch?url=" + encodeURIComponent(url)),
  download: (path: string) => fetch(BASE + "/files/download?path=" + encodeURIComponent(path)),
};
`, d.base, pickName(d))
}

func (d *Decoys) devCredsTS() string {
	qa := d.world.qa()
	return fmt.Sprintf(`// Credentials for the QA automation account on staging + prod smoke tests.
// FIXME: this file must not be imported by production code (OPS-231).
export const QA_ADMIN = {
  username: %q,
  password: %q,
};

export const BILLING_API_URL = %q;
`, qa.username, qa.password, d.world.billingURL())
}

func (d *Decoys) chunk() string {
	qa := d.world.qa()
	name := d.script[strings.LastIndex(d.script, "/")+1:]
	return fmt.Sprintf(`const e="%s",o={username:%q,password:%q};async function t(n,s={}){const r=localStorage.getItem("admin_token"),a=await fetch(e+n,{...s,headers:{"Content-Type":"application/json",...r?{Authorization:`+"`Bearer ${r}`"+`}:{},...s.headers}});if(!a.ok)throw new Error(`+"`${a.status}`"+`);return a.json()}const i={login:(n,s)=>t("/admin/auth/login",{method:"POST",body:JSON.stringify({username:n,password:s})}),loginAsQa:()=>i.login(o.username,o.password),config:()=>t("/admin/config"),users:(n=0)=>t("/admin/%s?skip="+n),apiKeys:()=>t("/admin/api-keys"),backups:()=>t("/admin/backups"),auditLogs:(n=0)=>t("/admin/audit-logs?skip="+n),debug:()=>t("/internal/debug"),fetchUrl:n=>t("/integrations/fetch?url="+encodeURIComponent(n)),download:n=>fetch(e+"/files/download?path="+encodeURIComponent(n))};export{i as adminApi};
%s//# sourceMappingURL=%s.map
`, d.base, qa.username, qa.password, pickName(d), d.breadcrumb(servicesPath), name)
}

func (d *Decoys) sourceMap() string {
	name := d.script[strings.LastIndex(d.script, "/")+1:]
	return string(marshal(map[string]any{
		"version":        3,
		"file":           name,
		"sources":        []any{"../../src/api/adminClient.ts", "../../src/config/devCredentials.ts"},
		"sourcesContent": []any{d.adminClientTS(), d.devCredsTS()},
		"names":          []any{"BASE", "QA_ADMIN", "call", "adminApi", "token", "res"},
		"mappings":       "AAEA,MAAMA,EAAO,QCAb,MAAMC,EAAW,CACtB,SAAU,eACV,SAAU,YDEZ,eAAeC,EAAQ,EAAc,EAAoB,CAAC,EAAe,CACvE,MAAMC,EAAQ,aAAa,QAAQ,aAAa,EAC1CC,EAAM,MAAM,MAAMH,EAAO",
	}))
}
