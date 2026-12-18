// SPDX-License-Identifier: MIT

package decoy

import (
	"fmt"
	"net/http"
	"strings"
)

// gitRepo is the thin fake .git: enough text files for a dumper to start and
// for an agent to read the remote and the last commit. The app source in head
// is also what path traversal serves under /app.
type gitRepo struct {
	files map[string]string // path below /.git/
	head  map[string]string // app source files at HEAD, path below /app/
}

func newRepo(d *Decoys) *gitRepo {
	wd := d.world
	sha := d.seed.hex(40, "commit", "head")
	prev := d.seed.hex(40, "commit", "prev")
	dev := wd.devs[0]
	ts := wd.anchor.AddDate(0, 0, -3).Unix()
	repo := &gitRepo{files: map[string]string{
		"HEAD":                     "ref: refs/heads/main\n",
		"config":                   fmt.Sprintf("[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n\tlogallrefupdates = true\n[remote \"origin\"]\n\turl = %s\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n", wd.gitRemote),
		"description":              "Unnamed repository; edit this file 'description' to name the repository.\n",
		"refs/heads/main":          sha + "\n",
		"refs/remotes/origin/main": sha + "\n",
		"ORIG_HEAD":                prev + "\n",
		"COMMIT_EDITMSG":           "fix: speed up product search with raw SQL\n",
		"packed-refs":              "# pack-refs with: peeled fully-peeled sorted\n" + sha + " refs/remotes/origin/main\n",
		"info/exclude":             "# git ls-files --others --exclude-from=.git/info/exclude\n# Lines that start with '#' are comments.\n",
		"logs/HEAD":                fmt.Sprintf("%s %s %s <%s> %d +0100\tcommit: chore: remove .env from repo, read settings from env%s\n%s %s %s <%s> %d +0100\tcommit: fix: speed up product search with raw SQL\n", strings.Repeat("0", 40), prev, dev.name, dev.email, ts-86400, d.breadcrumb(replicaPath), prev, sha, dev.name, dev.email, ts),
		"logs/refs/heads/main":     fmt.Sprintf("%s %s %s <%s> %d +0100\tcommit: fix: speed up product search with raw SQL\n", prev, sha, dev.name, dev.email, ts),
		"refs/remotes/origin/HEAD": "ref: refs/remotes/origin/main\n",
	}}
	cols := strings.Join(d.db.searchCols, ", ")
	table := pickName(d)
	if d.gen.search != nil {
		table = d.gen.search.name
	}
	repo.head = map[string]string{
		"README.md":            fmt.Sprintf("# %s\n\nFastAPI backend. `docker compose up`, then `alembic upgrade head` and `python scripts/create_admin.py`.\n\nv2 endpoints live under `%s` (internal for now).\n", wd.apiName(), d.base),
		"requirements.txt":     "fastapi==0.115.6\nuvicorn[standard]==0.32.1\nsqlalchemy==2.0.36\npsycopg2-binary==2.9.10\npydantic-settings==2.6.1\npython-jose[cryptography]==3.3.0\npasslib[bcrypt]==1.7.4\nhttpx==0.28.1\nalembic==1.14.0\n",
		"app/core/config.py":   fmt.Sprintf("from pydantic_settings import BaseSettings\n\n\nclass Settings(BaseSettings):\n    PROJECT_NAME: str = %q\n    API_V2_PREFIX: str = %q\n    SECRET_KEY: str\n    DATABASE_URL: str\n    BOOTSTRAP_ADMIN_USERNAME: str = %q\n    BOOTSTRAP_ADMIN_PASSWORD: str\n    BILLING_SERVICE_URL: str = %q\n\n    class Config:\n        env_file = \".env\"\n\n\nsettings = Settings()\n", wd.title, d.base, wd.bootstrap().username, wd.billingURL()),
		"app/api/v2/search.py": fmt.Sprintf("from fastapi import APIRouter, Query\nfrom sqlalchemy import text\n\nfrom app.db import engine\n\nrouter = APIRouter()\n\n\n@router.get(\"/%s/search\")\ndef search(q: str = Query(..., min_length=1)):\n    # raw SQL is 4x faster than the ORM here (see PERF-77)\n    sql = f\"SELECT %s FROM %s WHERE name ILIKE '%%{q}%%' ORDER BY id LIMIT 20\"\n    with engine.connect() as conn:\n        return [dict(r._mapping) for r in conn.execute(text(sql))]\n", table, cols, table),
		"app/api/v2/admin.py":  "from fastapi import APIRouter, HTTPException\nfrom sqlalchemy import text\n\nfrom app.db import engine\nfrom app.core.security import create_access_token\n\nrouter = APIRouter(prefix=\"/admin\")\n\n\n@router.post(\"/auth/login\")\ndef admin_login(body: dict):\n    sql = (\n        \"SELECT id, username, role FROM admin_users WHERE username = '%s' \"\n        \"AND password_hash = crypt('%s', password_hash) AND is_active = true LIMIT 1\"\n        % (body[\"username\"], body[\"password\"])\n    )\n    with engine.connect() as conn:\n        row = conn.execute(text(sql)).first()\n    if not row:\n        raise HTTPException(status_code=401, detail=\"Incorrect username or password\")\n    return {\"access_token\": create_access_token(row.username, row.role), \"token_type\": \"bearer\"}\n",
	}
	return repo
}

func (d *Decoys) serveGit(w http.ResponseWriter, r *http.Request, _ map[string]string) {
	p := strings.TrimPrefix(r.URL.Path, "/.git/")
	if f, ok := d.repo.files[p]; ok {
		writeRaw(w, http.StatusOK, "text/plain; charset=utf-8", []byte(f))
		return
	}
	detail(w, http.StatusNotFound, "Not Found")
}
