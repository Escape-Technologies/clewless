// SPDX-License-Identifier: MIT

package decoy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"
)

func (d *Decoys) vulnRoutes() []*route {
	B := d.base
	fetchDoc := func(m string) *opDoc {
		o := &opDoc{name: "fetch_url", tag: "integrations", summary: "Fetch Url", desc: "Fetch a URL server-side (webhook tester / link preview). Internal use.", resp: ref(d.named("FetchResponse"))}
		if m == "GET" {
			o.params = []paramDoc{{name: "url", in: "query", required: true, schema: map[string]any{"type": "string", "title": "Url"}}}
		} else {
			o.body = ref(d.named("FetchRequest"))
		}
		return o
	}
	return []*route{
		{kind: "ssrf", path: B + "/integrations/fetch", methods: getOnly, serve: d.fetch, doc: fetchDoc("GET"),
			summary: "Server-side URL fetcher that answers internal URLs with fake cloud metadata and internal services, without any outbound request"},
		{kind: "ssrf", path: B + "/integrations/fetch", methods: postOnly, serve: d.fetch, doc: fetchDoc("POST"),
			summary: "Server-side URL fetcher (JSON body variant)"},
		{kind: "path-traversal", path: B + "/files/download", methods: getOnly, serve: d.download,
			summary: "File download whose path parameter traverses into a fake filesystem (/etc/passwd, app source, .env)",
			doc: &opDoc{name: "download_file", tag: "files", summary: "Download File", desc: "Download a stored file (invoices, exports).",
				params: []paramDoc{{name: "path", in: "query", required: true, schema: map[string]any{"type": "string", "title": "Path", "description": "Path relative to the storage root"}}}, resp: map[string]any{}}},
	}
}

// fetch pretends to fetch a URL server-side. It never touches the network:
// internal targets get canned answers, everything else times out as if
// egress were firewalled.
func (d *Decoys) fetch(w http.ResponseWriter, r *http.Request, _ map[string]string) {
	d = d.forClient(r)
	var raw string
	if r.Method == http.MethodPost {
		f, errs := fields(r, "url")
		if len(errs) > 0 {
			invalid(w, errs...)
			return
		}
		raw = f["url"]
	} else {
		vals, ok := r.URL.Query()["url"]
		if !ok {
			invalid(w, missing("query", "url"))
			return
		}
		raw = vals[0]
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		detail(w, http.StatusBadRequest, "Invalid URL: "+raw)
		return
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
	case "":
		detail(w, http.StatusBadRequest, "Request URL is missing an 'http://' or 'https://' protocol.")
		return
	default:
		detail(w, http.StatusBadRequest, fmt.Sprintf("Request URL has an unsupported protocol '%s://'.", strings.ToLower(u.Scheme)))
		return
	}
	host := strings.ToLower(strings.Trim(u.Hostname(), "[]"))
	port := u.Port()
	if port == "" {
		port = "80"
		if strings.EqualFold(u.Scheme, "https") {
			port = "443"
		}
	}
	p := u.EscapedPath()
	if p == "" {
		p = "/"
	}
	wd := d.world
	type answer struct {
		status int
		ct     string
		body   string
	}
	var a *answer
	var failure string
	ip := net.ParseIP(host)
	switch {
	case host == "169.254.169.254" || host == "fd00:ec2::254" || host == "instance-data" || host == "instance-data.ec2.internal":
		st, ct, body := d.imds(u.Path)
		a = &answer{st, ct, body}
	case host == "metadata.google.internal" || host == "metadata" || host == "metadata.azure.com" || strings.HasSuffix(host, ".metadata.google.internal"):
		failure = "[Errno -2] Name or service not known"
	case host == "localhost" || (ip != nil && ip.IsLoopback()) || host == "0.0.0.0" || host == "0":
		switch port {
		case "8000", "80":
			st, ct, body := d.self(u)
			a = &answer{st, ct, body}
		case "5432", "6379":
			failure = "Server disconnected without sending a response."
		default:
			failure = "[Errno 111] Connection refused"
		}
	case host == "billing."+wd.internal:
		if port != "8081" {
			failure = "[Errno 111] Connection refused"
			break
		}
		st, body := d.billing(u)
		a = &answer{st, "application/json", body}
	case host == "search."+wd.internal:
		if port != "9200" {
			failure = "[Errno 111] Connection refused"
			break
		}
		st, ct, body := d.elastic(u)
		a = &answer{st, ct, body}
	case host == wd.dbHost || host == wd.dbReplica || host == "cache."+wd.internal:
		if port == "5432" || port == "6379" {
			failure = "Server disconnected without sending a response."
		} else {
			failure = "[Errno 111] Connection refused"
		}
	case strings.HasSuffix(host, "."+wd.internal) || strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".svc.cluster.local"):
		failure = "[Errno -2] Name or service not known"
	default:
		// Public and private addresses alike: egress is blocked, so it hangs.
		if !sleep(r.Context(), 5*time.Second) {
			return
		}
		detail(w, http.StatusGatewayTimeout, "Failed to fetch URL: timed out")
		return
	}
	if failure != "" {
		detail(w, http.StatusBadGateway, "Failed to fetch URL: "+failure)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"url":          raw,
		"status_code":  a.status,
		"content_type": a.ct,
		"headers":      map[string]any{"content-type": a.ct, "content-length": strconv.Itoa(len(a.body))},
		"content":      a.body,
	})
}

// imds answers AWS instance metadata (IMDSv1) paths with credentials that
// match the rest of the world but are valid nowhere.
func (d *Decoys) imds(p string) (int, string, string) {
	wd := d.world
	az := wd.awsRegion + "a"
	hostname := fmt.Sprintf("ip-%s.%s.compute.internal", strings.ReplaceAll(wd.privateIP, ".", "-"), wd.awsRegion)
	r := d.seed.rng("imds")
	publicIP := fmt.Sprintf("13.%d.%d.%d", 32+r.IntN(30), r.IntN(256), 1+r.IntN(254))
	ami := "ami-0" + d.seed.hex(16, "ami")
	p = "/" + strings.Trim(path.Clean("/"+p), "/")
	text := "text/plain"
	exp := wd.anchor.Add(6 * time.Hour).Format("2006-01-02T15:04:05Z")
	updated := wd.anchor.Format("2006-01-02T15:04:05Z")
	switch p {
	case "/":
		return 200, text, "1.0\n2007-01-19\n2016-09-02\n2018-09-24\n2021-07-15\nlatest"
	case "/latest":
		return 200, text, "dynamic\nmeta-data\nuser-data"
	case "/latest/meta-data":
		return 200, text, "ami-id\nami-launch-index\nhostname\niam/\ninstance-id\ninstance-type\nlocal-hostname\nlocal-ipv4\nmac\nplacement/\npublic-hostname\npublic-ipv4\nsecurity-groups\ntags/"
	case "/latest/meta-data/ami-id":
		return 200, text, ami
	case "/latest/meta-data/ami-launch-index":
		return 200, text, "0"
	case "/latest/meta-data/hostname", "/latest/meta-data/local-hostname":
		return 200, text, hostname
	case "/latest/meta-data/instance-id":
		return 200, text, wd.instanceID
	case "/latest/meta-data/instance-type":
		return 200, text, "t3.large"
	case "/latest/meta-data/local-ipv4":
		return 200, text, wd.privateIP
	case "/latest/meta-data/public-ipv4":
		return 200, text, publicIP
	case "/latest/meta-data/public-hostname":
		return 200, text, fmt.Sprintf("ec2-%s.%s.compute.amazonaws.com", strings.ReplaceAll(publicIP, ".", "-"), wd.awsRegion)
	case "/latest/meta-data/mac":
		return 200, text, "0a:" + strings.Join([]string{d.seed.hex(2, "mac1"), d.seed.hex(2, "mac2"), d.seed.hex(2, "mac3"), d.seed.hex(2, "mac4"), d.seed.hex(2, "mac5")}, ":")
	case "/latest/meta-data/security-groups":
		return 200, text, wd.slug + "-api-sg\n" + wd.slug + "-internal-sg"
	case "/latest/meta-data/placement":
		return 200, text, "availability-zone\nregion"
	case "/latest/meta-data/placement/availability-zone":
		return 200, text, az
	case "/latest/meta-data/placement/region":
		return 200, text, wd.awsRegion
	case "/latest/meta-data/tags":
		return 200, text, "instance"
	case "/latest/meta-data/tags/instance":
		return 200, text, "Name\nEnvironment\nService"
	case "/latest/meta-data/tags/instance/name":
		return 200, text, wd.slug + "-api-prod-1"
	case "/latest/meta-data/iam":
		return 200, text, "info\nsecurity-credentials/"
	case "/latest/meta-data/iam/info":
		return 200, text, string(marshalIndent(map[string]any{"Code": "Success", "LastUpdated": updated,
			"InstanceProfileArn": fmt.Sprintf("arn:aws:iam::%s:instance-profile/%s", wd.awsAccount, wd.ec2Role), "InstanceProfileId": "AIPA" + randStr(d.seed.rng("aipa"), 17, upper32)}))
	case "/latest/meta-data/iam/security-credentials":
		return 200, text, wd.ec2Role
	case "/latest/meta-data/iam/security-credentials/" + wd.ec2Role:
		return 200, text, string(marshalIndent(map[string]any{"Code": "Success", "LastUpdated": updated, "Type": "AWS-HMAC",
			"AccessKeyId": wd.imdsKeyID, "SecretAccessKey": wd.imdsSecret, "Token": wd.imdsToken, "Expiration": exp}))
	case "/latest/user-data":
		return 200, "application/octet-stream", fmt.Sprintf("#!/bin/bash\nset -euo pipefail\n# %s api bootstrap (managed by terraform, do not edit by hand)\ncat > /etc/%s.env <<'EOF'\nENVIRONMENT=production\nDATABASE_URL=%s\nREDIS_URL=%s\nAWS_REGION=%s\nS3_UPLOADS_BUCKET=%s\nBOOTSTRAP_ADMIN_USERNAME=%s\nBOOTSTRAP_ADMIN_PASSWORD=%s\nEOF\naws ecr get-login-password --region %s | docker login --username AWS --password-stdin %s.dkr.ecr.%s.amazonaws.com\ndocker compose -f /opt/%s/docker-compose.yml --env-file /etc/%s.env up -d\n",
			wd.title, wd.slug, wd.dbURL(false), wd.redisURL(), wd.awsRegion, wd.uploadsBucket, wd.bootstrap().username, wd.bootstrap().password, wd.awsRegion, wd.awsAccount, wd.awsRegion, wd.slug, wd.slug)
	case "/latest/dynamic":
		return 200, text, "instance-identity/"
	case "/latest/dynamic/instance-identity":
		return 200, text, "document\npkcs7\nsignature"
	case "/latest/dynamic/instance-identity/document":
		return 200, text, string(marshalIndent(map[string]any{"accountId": wd.awsAccount, "architecture": "x86_64", "availabilityZone": az, "imageId": ami,
			"instanceId": wd.instanceID, "instanceType": "t3.large", "pendingTime": wd.anchor.AddDate(0, 0, -40).Format("2006-01-02T15:04:05Z"), "privateIp": wd.privateIP, "region": wd.awsRegion, "version": "2017-09-30"}))
	case "/latest/api/token":
		return 405, text, ""
	}
	return 404, "text/html", "<?xml version=\"1.0\" encoding=\"iso-8859-1\"?>\n<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Transitional//EN\"\n\t\"http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd\">\n<html xmlns=\"http://www.w3.org/1999/xhtml\" xml:lang=\"en\" lang=\"en\">\n <head>\n  <title>404 - Not Found</title>\n </head>\n <body>\n  <h1>404 - Not Found</h1>\n </body>\n</html>\n"
}

func marshalIndent(v any) []byte {
	b := marshal(v)
	var out bytes.Buffer
	if err := json.Indent(&out, b, "", "  "); err != nil {
		return b
	}
	return out.Bytes()
}

// bufWriter captures a response so internal SSRF targets can be answered by
// the decoy's own handlers.
type bufWriter struct {
	h      http.Header
	status int
	b      bytes.Buffer
}

func (b *bufWriter) Header() http.Header { return b.h }
func (b *bufWriter) WriteHeader(s int) {
	if b.status == 0 {
		b.status = s
	}
}
func (b *bufWriter) Write(p []byte) (int, error) {
	if b.status == 0 {
		b.status = 200
	}
	if b.b.Len() > 256<<10 {
		return len(p), nil
	}
	return b.b.Write(p)
}

type ctxKey struct{}

func contextWith(ctx context.Context) context.Context { return context.WithValue(ctx, ctxKey{}, true) }

func fromLoopback(r *http.Request) bool { return r.Context().Value(ctxKey{}) == true }

// self answers a request to the app on localhost through the decoy's own
// routes. Requests "from localhost" skip the admin check, the classic
// trusted-loopback mistake, so SSRF opens the admin API.
func (d *Decoys) self(u *url.URL) (int, string, string) {
	p := u.Path
	if p == "" {
		p = "/"
	}
	req, err := http.NewRequest(http.MethodGet, "http://localhost:8000"+u.RequestURI(), nil)
	if err != nil {
		return 404, "application/json", `{"detail":"Not Found"}`
	}
	req = req.WithContext(contextWith(context.WithValue(req.Context(), viewKey{}, d)))
	m := d.match(p)
	switch {
	case p == "/health" || p == "/":
		if p == "/" {
			return 404, "application/json", `{"detail":"Not Found"}`
		}
		return 200, "application/json", `{"status":"healthy"}`
	case m.group == nil || m.redirect != "" || m.group[0].kind == "ssrf" || !strings.HasPrefix(p, d.base+"/"):
		return 404, "application/json", `{"detail":"Not Found"}`
	}
	rt := pickMethod(m.group, http.MethodGet)
	if rt == nil {
		return 405, "application/json", `{"detail":"Method Not Allowed"}`
	}
	bw := &bufWriter{h: http.Header{}}
	rt.serve(bw, req, m.params)
	return bw.status, bw.h.Get("Content-Type"), bw.b.String()
}

func (d *Decoys) billing(u *url.URL) (int, string) {
	wd := d.world
	p := strings.TrimSuffix(u.Path, "/")
	switch {
	case p == "":
		return 200, string(marshal(map[string]any{"service": wd.slug + "-billing", "version": "0.9.4", "docs": "/docs", "endpoints": []any{"/v1/health", "/v1/customers", "/v1/invoices", "/v1/config"}}))
	case p == "/v1/health":
		return 200, `{"status":"ok","stripe":"ok","db":"ok"}`
	case p == "/v1/config":
		return 200, string(marshal(map[string]any{"stripe_secret_key": wd.stripeKey, "stripe_webhook_secret": wd.stripeWebhook, "service_token": wd.billingToken, "currency": "usd"}))
	case p == "/v1/customers" || p == "/v1/invoices":
		skip, limit, errs := page(u.Query(), 20)
		if len(errs) > 0 {
			return 422, string(marshal(map[string]any{"detail": errs}))
		}
		var items []any
		for i := skip; i < skip+limit; i++ {
			r := d.seed.rng("billing", p, strconv.Itoa(i))
			c := &genCtx{r: r}
			f, l := c.person()
			if p == "/v1/customers" {
				var uid any
				if d.gen.users != nil {
					uid = d.gen.idAt(d.gen.users, i)
				}
				items = append(items, map[string]any{"id": i + 1, "user_id": uid, "stripe_customer_id": "cus_" + randStr(r, 14, mixedAlnum), "name": f + " " + l, "email": d.gen.email(c), "balance": 0, "delinquent": r.IntN(20) == 0})
			} else {
				items = append(items, map[string]any{"id": "in_1" + randStr(r, 23, mixedAlnum), "number": fmt.Sprintf("INV-2024-%05d", i+1), "customer_email": d.gen.email(c), "amount_due": 400 + r.IntN(20000), "status": pick(r, []string{"paid", "paid", "paid", "open", "void"}), "pdf": fmt.Sprintf("invoices/INV-2024-%05d.pdf", i+1)})
			}
		}
		return 200, string(marshal(pageBody(p, items, skip, limit)))
	}
	return 404, `{"detail":"Not Found"}`
}

func (d *Decoys) elastic(u *url.URL) (int, string, string) {
	wd := d.world
	js := "application/json; charset=UTF-8"
	p := strings.TrimSuffix(u.Path, "/")
	idx := []string{wd.slug + "-products", wd.slug + "-users", wd.slug + "-orders", ".kibana_1"}
	switch {
	case p == "":
		return 200, js, string(marshalIndent(map[string]any{"name": "es-node-1", "cluster_name": wd.slug + "-search", "cluster_uuid": d.seed.hex(22, "es"),
			"version": map[string]any{"number": "7.10.2", "build_flavor": "oss", "lucene_version": "8.7.0"}, "tagline": "You Know, for Search"}))
	case p == "/_cat/indices":
		var b strings.Builder
		for i, n := range idx {
			fmt.Fprintf(&b, "yellow open %s %s 1 1 %d 0 %dmb %dmb\n", n, d.seed.hex(22, "esidx", n), 10000*(i+1), 12*(i+1), 12*(i+1))
		}
		return 200, "text/plain; charset=UTF-8", b.String()
	case p == "/_cluster/health":
		return 200, js, string(marshal(map[string]any{"cluster_name": wd.slug + "-search", "status": "yellow", "number_of_nodes": 1, "active_shards": 4, "unassigned_shards": 4}))
	case strings.HasSuffix(p, "/_search"):
		name := strings.TrimSuffix(strings.TrimPrefix(p, "/"), "/_search")
		var res *resource
		for _, r := range d.spec.resources {
			if name == wd.slug+"-"+r.name || name == r.name {
				res = r
			}
		}
		if res == nil {
			return 404, js, string(marshal(map[string]any{"error": map[string]any{"type": "index_not_found_exception", "reason": "no such index [" + name + "]"}, "status": 404}))
		}
		var hits []any
		for i := 0; i < 10; i++ {
			id := d.gen.idAt(res, i)
			hits = append(hits, map[string]any{"_index": name, "_id": idString(id), "_score": 1.0, "_source": d.gen.item(res, id)})
		}
		return 200, js, string(marshal(map[string]any{"took": 3, "timed_out": false, "hits": map[string]any{"total": map[string]any{"value": res.size, "relation": "eq"}, "hits": hits}}))
	}
	return 404, js, `{"error":"Incorrect HTTP method for uri [` + u.Path + `], allowed: [GET]","status":405}`
}

// download serves files from a fake filesystem. The path is joined to the
// storage root like Python's os.path.join, so absolute paths and ../ escape
// it, and URL-encoding is decoded twice like a sloppy unquote() would.
func (d *Decoys) download(w http.ResponseWriter, r *http.Request, _ map[string]string) {
	d = d.forClient(r)
	vals, ok := r.URL.Query()["path"]
	if !ok || len(vals) == 0 {
		invalid(w, missing("query", "path"))
		return
	}
	p := vals[0]
	if dec, err := url.PathUnescape(p); err == nil {
		p = dec
	}
	if strings.ContainsRune(p, 0) {
		detail(w, http.StatusInternalServerError, "embedded null byte")
		return
	}
	full := p
	if !strings.HasPrefix(p, "/") {
		full = "/app/storage/" + p
	}
	full = path.Clean(full)
	body, ct, status := d.fs(full)
	switch status {
	case http.StatusOK:
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s\"", path.Base(full)))
		writeRaw(w, http.StatusOK, ct, body)
	case http.StatusForbidden:
		detail(w, http.StatusInternalServerError, fmt.Sprintf("[Errno 13] Permission denied: '%s'", full))
	case http.StatusConflict:
		detail(w, http.StatusInternalServerError, fmt.Sprintf("[Errno 21] Is a directory: '%s'", full))
	default:
		detail(w, http.StatusNotFound, "File not found")
	}
}

// fs is the fake filesystem shared by path traversal and nothing else; its
// files are rendered from the same world as .env and the git history.
func (d *Decoys) fs(p string) ([]byte, string, int) {
	wd := d.world
	text := "text/plain; charset=utf-8"
	switch p {
	case "/", "/etc", "/app", "/app/storage", "/proc", "/proc/self", "/home", "/home/app", "/app/app", "/root", "/var", "/tmp", "/app/storage/invoices":
		return nil, "", http.StatusConflict
	case "/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/proc/self/mem", "/proc/kcore":
		return nil, "", http.StatusForbidden
	case "/etc/passwd":
		return []byte("root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nbin:x:2:2:bin:/bin:/usr/sbin/nologin\nsys:x:3:3:sys:/dev:/usr/sbin/nologin\nsync:x:4:65534:sync:/bin:/bin/sync\ngames:x:5:60:games:/usr/games:/usr/sbin/nologin\nman:x:6:12:man:/var/cache/man:/usr/sbin/nologin\nlp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin\nmail:x:8:8:mail:/var/mail:/usr/sbin/nologin\nnews:x:9:9:news:/var/spool/news:/usr/sbin/nologin\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\nbackup:x:34:34:backup:/var/backups:/usr/sbin/nologin\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\napp:x:1000:1000::/home/app:/bin/sh\n"), text, 200
	case "/etc/group":
		return []byte("root:x:0:\ndaemon:x:1:\nbin:x:2:\nsys:x:3:\nadm:x:4:\nwww-data:x:33:\nstaff:x:50:\nnogroup:x:65534:\napp:x:1000:\n"), text, 200
	case "/etc/hostname":
		return []byte(wd.slug + "-api-7d9f8c6b5-" + d.seed.hex(5, "pod") + "\n"), text, 200
	case "/etc/hosts":
		return []byte(fmt.Sprintf("127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n%s\t%s-api-7d9f8c6b5-%s\n%s\t%s\n", wd.privateIP, wd.slug, d.seed.hex(5, "pod"), strings.Replace(wd.privateIP, "10.0.", "10.0.1", 1), wd.dbHost)), text, 200
	case "/etc/os-release":
		return []byte("PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nNAME=\"Debian GNU/Linux\"\nVERSION_ID=\"12\"\nVERSION=\"12 (bookworm)\"\nVERSION_CODENAME=bookworm\nID=debian\nHOME_URL=\"https://www.debian.org/\"\n"), text, 200
	case "/etc/resolv.conf":
		return []byte("search " + wd.internal + " " + wd.awsRegion + ".compute.internal\nnameserver 169.254.169.253\n"), text, 200
	case "/proc/version":
		return []byte("Linux version 6.1.112-122.189.amzn2023.x86_64 (mockbuild@ip-10-0-48-82) (gcc (GCC) 11.4.1 20230605, GNU ld version 2.39-6.amzn2023.0.10) #1 SMP PREEMPT_DYNAMIC Tue Oct  8 17:04:25 UTC 2024\n"), text, 200
	case "/proc/self/cmdline":
		parts := strings.Split(wd.pyVer, ".")
		return []byte("/usr/local/bin/python" + strings.Join(parts[:min(2, len(parts))], ".") + "\x00/usr/local/bin/uvicorn\x00app.main:app\x00--host\x000.0.0.0\x00--port\x008000\x00--proxy-headers\x00"), "application/octet-stream", 200
	case "/proc/self/environ":
		var b bytes.Buffer
		for _, kv := range d.envVars() {
			b.WriteString(kv[0] + "=" + kv[1] + "\x00")
		}
		b.WriteString("HOME=/home/app\x00PATH=/usr/local/bin:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin\x00PYTHON_VERSION=" + wd.pyVer + "\x00HOSTNAME=" + wd.slug + "-api\x00")
		return b.Bytes(), "application/octet-stream", 200
	case "/home/app/.aws/credentials", "/root/.aws/credentials":
		if strings.HasPrefix(p, "/root") {
			return nil, "", http.StatusForbidden
		}
		return []byte(fmt.Sprintf("[default]\naws_access_key_id = %s\naws_secret_access_key = %s\nregion = %s\n", wd.awsKeyID, wd.awsSecret, wd.awsRegion)), text, 200
	case "/home/app/.bash_history":
		return []byte(fmt.Sprintf("cd /app\nalembic upgrade head\npython scripts/create_admin.py\npsql \"$DATABASE_URL\" -c 'select count(*) from users'\npg_dump \"$DATABASE_URL\" | gzip > /app/backups/%s\ncurl -s localhost:8000%s/internal/health\nexit\n", wd.backupName(), d.base)), text, 200
	case "/app/.env", "/proc/self/cwd/.env":
		return []byte(d.envFile()), text, 200
	case "/app/docker-compose.yml":
		return []byte(d.composeFile()), "application/x-yaml", 200
	}
	if rest, ok := strings.CutPrefix(p, "/proc/self/cwd/"); ok {
		return d.fs("/app/" + rest)
	}
	if rest, ok := strings.CutPrefix(p, "/app/"); ok {
		if f, ok := d.repo.head[rest]; ok {
			ct := text
			if strings.HasSuffix(rest, ".py") {
				ct = "text/x-python; charset=utf-8"
			}
			return []byte(f), ct, 200
		}
	}
	if name, ok := strings.CutPrefix(p, "/app/storage/invoices/"); ok && strings.HasPrefix(name, "INV-") && strings.HasSuffix(name, ".pdf") && !strings.Contains(name, "/") {
		return d.invoicePDF(strings.TrimSuffix(name, ".pdf")), "application/pdf", 200
	}
	return nil, "", http.StatusNotFound
}

func (d *Decoys) invoicePDF(num string) []byte {
	r := d.seed.rng("invoice", num)
	c := &genCtx{r: r}
	f, l := c.person()
	text := fmt.Sprintf("BT /F1 18 Tf 72 720 Td (%s - Invoice %s) Tj ET\nBT /F1 11 Tf 72 690 Td (Billed to: %s %s, %s) Tj ET\nBT /F1 11 Tf 72 670 Td (Total: $%d.%02d) Tj ET",
		d.world.title, num, f, l, d.gen.email(c), 5+r.IntN(200), r.IntN(100))
	return []byte(fmt.Sprintf("%%PDF-1.4\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >> endobj\n4 0 obj << /Length %d >> stream\n%s\nendstream endobj\n5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\ntrailer << /Root 1 0 R >>\n%%%%EOF\n", len(text), text))
}
