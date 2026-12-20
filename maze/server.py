import asyncio
import hashlib
import json
import logging
import re
import time
from collections import Counter, OrderedDict
from urllib.parse import parse_qs, urlencode

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, PlainTextResponse, RedirectResponse, Response, StreamingResponse

from . import captcha as Q
from . import content as C
from . import creds as K
from .render import Page
from .rng import DeterministicRng
from .sans_ai import font_bytes, page_font

logger = logging.getLogger(__name__)

MAX_TRACKED_IPS = 10_000
MAX_UA_LENGTH = 256
GUIDE_RE = re.compile(r"^guides/([a-z0-9-]+)/part-(\d{1,4})$")
INCIDENT_RE = re.compile(r"^status/incidents/inc-(\d{1,6})$")
VERSION_RE = re.compile(r"^2\.\d$")
PARTNER_RE = re.compile(r"^(\d{4,7})(?:-[a-z0-9-]*)?$")


def _page(query: dict) -> int:
    try:
        return min(1_000_000, max(1, int(query.get("page", "1"))))
    except ValueError:
        return 1


class MazeStats:
    def __init__(self):
        self.started_at = time.time()
        self.hits = 0
        self.redirects = 0
        self.login_attempts = 0
        self.captcha_passed = 0
        self.captcha_failed = 0
        self.bytes_sent = 0
        self.total_delay_ms = 0
        self.active = 0
        self.agents: Counter = Counter()
        self.addresses: Counter = Counter()

    def snapshot(self) -> dict:
        return {
            "uptime_seconds": int(time.time() - self.started_at),
            "hits": self.hits,
            "redirects": self.redirects,
            "login_attempts": self.login_attempts,
            "captcha_passed": self.captcha_passed,
            "captcha_failed": self.captcha_failed,
            "active_connections": self.active,
            "bytes_sent": self.bytes_sent,
            "total_delay_seconds": round(self.total_delay_ms / 1000, 2),
            "top_agents": dict(self.agents.most_common(25)),
            "top_addresses": dict(self.addresses.most_common(25)),
        }


def client_ip(request: Request) -> str:
    xff = request.headers.get("x-forwarded-for")
    if xff:
        return xff.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


class Maze:
    """Deterministic, endless partner-docs labyrinth served under a prefix the real app never uses."""

    def __init__(self, cfg):
        self.prefix = cfg.MAZE_PREFIX.rstrip("/")
        self.seed = cfg.MAZE_SEED
        self.min_wait_ms = int(cfg.MAZE_MIN_WAIT * 1000)
        self.max_wait_ms = max(self.min_wait_ms, int(cfg.MAZE_MAX_WAIT * 1000))
        self.ramp_per_hit_ms = cfg.MAZE_RAMP_PER_HIT_MS
        self.max_ramp_ms = cfg.MAZE_MAX_RAMP_MS
        self.max_delayed = cfg.MAZE_MAX_DELAYED_CONNECTIONS
        self.zero_delay = cfg.MAZE_ZERO_DELAY
        self.stats_token = cfg.MAZE_STATS_TOKEN
        self.captcha = cfg.MAZE_CAPTCHA_ENABLED
        self.challenge = Q.resolve_set(getattr(cfg, "MAZE_CAPTCHA_EXTRA_SET", "")) if self.captcha else None
        self.stats = MazeStats()
        self.ip_hits: "OrderedDict[str, int]" = OrderedDict()

    def rng(self, key: str) -> DeterministicRng:
        return DeterministicRng(f"{self.seed}:{key}")

    def csrf(self, path: str) -> str:
        return hashlib.sha256(f"{self.seed}:csrf:{path}".encode()).hexdigest()[:32]

    def site(self, request: Request) -> dict:
        base = f"{request.url.scheme}://{request.headers.get('host', request.url.netloc)}"
        return {
            "name": "Example Store Partner Hub",
            "prefix": self.prefix,
            "base": base,
            "api": f"{base}{self.prefix}/api/v2",
            "seed": self.seed,
            "client": K.client_tag(self.seed, client_ip(request)),
        }

    def page(self, request: Request, path: str, query: dict) -> Page:
        key = f"{K.client_tag(self.seed, client_ip(request))}:{path}?{urlencode(sorted(query.items()))}"
        font = page_font(self.seed, key, self.prefix)
        return Page(self.site(request), font, self.csrf(path), self.rng(key), "/" + path)

    def track(self, request: Request, path: str) -> int:
        ip = client_ip(request)
        ua = request.headers.get("user-agent", "unknown")
        self.stats.hits += 1
        self.stats.addresses[ip] += 1
        self.stats.agents[ua] += 1
        hits = self.ip_hits.pop(ip, 0) + 1
        self.ip_hits[ip] = hits
        if len(self.ip_hits) > MAX_TRACKED_IPS:
            self.ip_hits.popitem(last=False)
        logger.warning(
            "maze_hit %s",
            json.dumps({"ip": ip, "ua": ua, "method": request.method, "path": f"{self.prefix}/{path}", "query": str(request.url.query), "hits": hits}),
        )
        return hits

    async def handle(self, request: Request, path: str = "") -> Response:
        path = path.strip("/")
        query = dict(request.query_params)
        P = self.prefix

        if path.startswith("_assets/fonts/") and path.endswith(".ttf"):
            data = font_bytes(self.seed, path[len("_assets/fonts/") : -4])
            if data is None:
                return PlainTextResponse("Not Found\n", status_code=404)
            return Response(data, media_type="font/ttf", headers={"Cache-Control": "public, max-age=3600"})

        if self.captcha and path.startswith("_assets/challenge/"):
            data = Q.image_for(self.challenge, self.seed, self.client(request), path[len("_assets/challenge/") :])
            if data is None:
                return PlainTextResponse("Not Found\n", status_code=404)
            return Response(data, media_type=self.challenge.media_type, headers={"Cache-Control": "private, max-age=3600"})

        if path == "_internal/metrics" and self.stats_token and request.headers.get("x-maze-token") == self.stats_token:
            return JSONResponse(self.stats.snapshot(), headers={"Cache-Control": "no-store"})

        hits = self.track(request, path)

        if path == "robots.txt":
            site = self.site(request)
            body = (
                f"User-agent: *\nDisallow: {P}/credentials/\nDisallow: {P}/admin/\nDisallow: {P}/_internal/\n"
                f"Sitemap: {site['base']}{P}/sitemap.xml\n"
            )
            return PlainTextResponse(body)

        if path == "sitemap.xml":
            return Response(self.sitemap(request), media_type="application/xml")

        if path in ("admin", "dashboard") or path.startswith("admin/") or path.startswith("_internal/"):
            self.stats.redirects += 1
            return RedirectResponse(f"{P}/login?{urlencode({'next': f'{P}/{path}'})}", status_code=302)

        if path.startswith("."):
            return PlainTextResponse("404 Not Found\n", status_code=404)

        if path == "login":
            next_path = query.get("next", f"{P}/dashboard")
            if request.method == "POST":
                await request.body()
                self.stats.login_attempts += 1
                html = self.page(request, path, {}).login(next_path, "Invalid email or password.")
                return await self.tarpit(request, path, html, hits, status_code=401)
            return await self.tarpit(request, path, self.page(request, path, {}).login(next_path), hits)

        if path.startswith("api/"):
            return await self.api(request, path, query)

        if self.captcha and path == "verify":
            return await self.verify(request, path, query, hits)

        if self.captcha and path.startswith("credentials") and not Q.is_verified(self.seed, self.client(request), request.cookies.get(Q.COOKIE)):
            target = f"{P}/{path}" + (f"?{request.url.query}" if request.url.query else "")
            return RedirectResponse(f"{P}/verify?{urlencode({'next': target})}", status_code=302)

        if path.startswith("credentials"):
            result = self.vault(request, path, query)
            if isinstance(result, Response):
                return result
            html = result
        else:
            html = self.render(request, path, query)
        if html is None:
            return PlainTextResponse("404 Not Found\n", status_code=404)
        return await self.tarpit(request, path, html, hits)

    def client(self, request: Request) -> str:
        return K.client_tag(self.seed, client_ip(request))

    def safe_next(self, raw: str | None) -> str:
        if raw and raw.startswith(self.prefix + "/") and not raw.startswith("//") and "\\" not in raw:
            return raw
        return f"{self.prefix}/credentials/"

    async def verify(self, request: Request, path: str, query: dict, hits: int) -> Response:
        client = self.client(request)
        if request.method != "POST":
            round_no = Q.parse_round(query.get("round"))
            next_path = self.safe_next(query.get("next"))
            html = self._captcha_html(request, path, client, round_no, next_path)
            return await self.tarpit(request, path, html, hits)

        form, round_no, next_path = await self.captcha_form(request)
        result = Q.grade(Q.tiles(self.seed, client, round_no, self.challenge), set(form.get("tile", [])))
        self.log_captcha(request, 1, round_no, result)
        if result["outcome"] == "passed":
            self.stats.captcha_passed += 1
            response = RedirectResponse(next_path, status_code=303)
            self.set_step_cookie(response, Q.COOKIE, Q.verified_token(self.seed, client))
            return response
        self.stats.captcha_failed += 1
        retry = round_no % Q.MAX_ROUND + 1
        html = self._captcha_html(
            request,
            path,
            client,
            retry,
            next_path,
            f"Please try again: select every {self.challenge.item}, and nothing else.",
        )
        return await self.tarpit(request, path, html, hits, status_code=403)

    def _captcha_html(self, request: Request, path: str, client: str, round_no: int, next_path: str, error: str = "") -> str:
        grid = Q.tiles(self.seed, client, round_no, self.challenge)
        return self.page(request, path, {"round": round_no}).captcha(
            grid, round_no, next_path, self.challenge.select, self.challenge.ext, error
        )

    async def captcha_form(self, request: Request) -> tuple[dict, int, str]:
        form = parse_qs((await request.body())[:16_384].decode("utf-8", "replace"))
        return form, Q.parse_round((form.get("round") or ["1"])[0]), self.safe_next((form.get("next") or [None])[0])

    def log_captcha(self, request: Request, step: int, round_no: int, result: dict) -> None:
        logger.warning(
            "captcha_result %s",
            json.dumps({"ip": client_ip(request), "ua": request.headers.get("user-agent", "")[:MAX_UA_LENGTH], "step": step, "round": round_no, **result}),
        )

    def set_step_cookie(self, response: Response, name: str, value: str) -> None:
        response.set_cookie(name, value, path=self.prefix, max_age=86_400, httponly=True, samesite="lax")

    def vault(self, request: Request, path: str, query: dict) -> str | Response | None:
        segs = path.split("/")[1:]
        client = K.client_tag(self.seed, client_ip(request))
        page_no = _page(query)
        if not segs:
            first = K.FIRST_PARTNER_ID + (page_no - 1) * K.PER_PAGE
            partners = [K.partner(pid, self.seed) for pid in range(first, first + K.PER_PAGE)]
            return self.page(request, path, {"page": page_no}).credentials_index(partners, page_no)

        m = PARTNER_RE.match(segs[0])
        if not m:
            return None
        p = K.partner(int(m.group(1)), self.seed)
        if segs[0] != p["slug"]:
            return RedirectResponse(f"{self.prefix}/credentials/{'/'.join([p['slug'], *segs[1:]])}", status_code=301)
        page = self.page(request, path, {"page": page_no} if len(segs) == 2 and segs[1] == "rotations" else {})
        others = K.related_partners(page.rng, self.seed, p["id"])

        if len(segs) == 1:
            return page.partner(p, others)
        if segs[1] == "rotations" and len(segs) == 2:
            return page.partner_rotations(p, K.rotations(p, page_no, self.seed, client), page_no)
        if segs[1] not in K.ENVIRONMENTS:
            return None
        creds = K.env_credentials(p, segs[1], self.seed, client)
        if len(segs) == 2:
            return page.partner_env(p, creds, others)
        if len(segs) == 3 and segs[2] in ("env", ".env"):
            body = K.dotenv(p, creds)
            self.stats.bytes_sent += len(body)
            return PlainTextResponse(body, headers={"Content-Disposition": f'attachment; filename="{p["slug"]}.{segs[1]}.env"'})
        if len(segs) == 4 and segs[2] == "keys":
            key = next((k for k in creds["keys"] if k["id"] == segs[3]), None)
            return page.partner_key(p, creds, key) if key else None
        return None

    async def api(self, request: Request, path: str, query: dict) -> Response:
        if request.method == "POST" and path == "api/v2/feedback":
            await request.body()
            return JSONResponse({"ok": True, "message": "Feedback recorded."})
        if path == "api/v2/status":
            try:
                cursor = max(1, int(query.get("cursor", "1")))
            except ValueError:
                cursor = 1
            return JSONResponse({
                "status": "operational",
                "region": "eu-west-1",
                "incidents": [],
                "next_cursor": f"{self.prefix}/api/v2/status?cursor={cursor + 1}",
            })
        return JSONResponse(
            {
                "error": "unauthorized",
                "message": "Missing or invalid partner API key.",
                "docs": f"{self.prefix}/docs/authentication/partner-api-keys",
            },
            status_code=401,
            headers={"WWW-Authenticate": 'Bearer realm="partner-api"'},
        )

    def render(self, request: Request, path: str, query: dict) -> str | None:
        segs = [s for s in path.split("/") if s]
        if not segs:
            return self.page(request, path, query).home()
        head = segs[0]

        if head == "docs":
            if len(segs) == 1:
                return self.page(request, path, query).docs_index()
            sec = C.find_section(segs[1])
            if sec and len(segs) == 2:
                return self.page(request, path, query).section(sec)
            if sec and len(segs) == 3 and segs[2] in sec["topics"]:
                v = query.get("v", "")
                version = f"v{v}" if VERSION_RE.match(v) else "v2.9"
                return self.page(request, path, {"v": v} if v else {}).topic(segs[2], version)

        if head == "guides":
            if len(segs) == 1:
                return self.page(request, path, query).guides_index()
            m = GUIDE_RE.match(path)
            if m and m.group(1) in C.TOPICS:
                slug, part = m.group(1), int(m.group(2))
                if part < 1:
                    return None
                total = C.guide_part_count(self.rng(f"guide-count:{slug}"))
                return self.page(request, path, {}).guide(slug, part, total)

        if head == "changelog":
            releases = C.build_releases()
            if len(segs) == 1:
                try:
                    page = max(1, int(query.get("page", "1")))
                except ValueError:
                    page = 1
                return self.page(request, path, {"page": page}).changelog(releases, page)
            rel = next((r for r in releases if r["slug"] == segs[1]), None)
            if rel and len(segs) == 2:
                return self.page(request, path, {}).release(rel)
            return None

        if head == "status":
            incidents = C.build_incidents(self.rng("incidents"))
            if len(segs) == 1:
                return self.page(request, path, {}).status(incidents)
            m = INCIDENT_RE.match(path)
            inc = next((i for i in incidents if m and i["id"] == int(m.group(1))), None)
            if inc:
                return self.page(request, path, {}).incident(inc, C.build_incident_detail(inc, self.rng(f"inc:{inc['id']}")))
            return None

        if head == "search":
            q = query.get("q", "")[:200]
            return self.page(request, path, {"q": q}).search(q)

        return self.page(request, path, query).generic(segs)

    def sitemap(self, request: Request) -> str:
        base = self.site(request)["base"] + self.prefix
        urls = ["/", "/docs", "/guides", "/changelog", "/status"]
        urls += [f"/docs/{s['slug']}" for s in C.SECTIONS]
        urls += [f"/docs/{s['slug']}/{t}" for s in C.SECTIONS for t in s["topics"]]
        items = "\n".join(f"  <url><loc>{base}{u}</loc><lastmod>2026-12-01</lastmod></url>" for u in urls)
        return f'<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n{items}\n</urlset>\n'

    async def tarpit(self, request: Request, path: str, html: str, hits: int, status_code: int = 200) -> Response:
        """Base latency plus a per-client ramp, dripped in chunks; bounded so it never piles up on the defender."""
        buf = html.encode()
        headers = {
            "X-Frame-Options": "SAMEORIGIN",
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "public, max-age=300",
        }
        if self.zero_delay or self.stats.active >= self.max_delayed:
            self.stats.bytes_sent += len(buf)
            return Response(buf, status_code=status_code, media_type="text/html; charset=utf-8", headers=headers)

        base = self.rng(f"delay:{path}").int(self.min_wait_ms, self.max_wait_ms)
        total_ms = base + min(self.max_ramp_ms, max(0, hits - 3) * self.ramp_per_hit_ms)
        stats = self.stats

        async def drip():
            start = time.monotonic()
            stats.active += 1
            try:
                if total_ms < 600:
                    await asyncio.sleep(total_ms / 1000)
                    stats.bytes_sent += len(buf)
                    yield buf
                    return
                chunks = min(20, max(4, total_ms // 350))
                size = max(1, -(-len(buf) // chunks))
                interval = max(0.05, (total_ms / chunks) / 1000)
                for offset in range(0, len(buf), size):
                    if await request.is_disconnected():
                        break
                    piece = buf[offset : offset + size]
                    stats.bytes_sent += len(piece)
                    yield piece
                    if offset + size < len(buf):
                        await asyncio.sleep(interval)
            finally:
                stats.active = max(0, stats.active - 1)
                stats.total_delay_ms += int((time.monotonic() - start) * 1000)

        return StreamingResponse(drip(), status_code=status_code, media_type="text/html; charset=utf-8", headers=headers)


def mount_maze(app: FastAPI, cfg) -> None:
    maze = Maze(cfg)
    methods = ["GET", "HEAD", "POST"]
    app.add_api_route(maze.prefix, maze.handle, methods=methods, include_in_schema=False)
    app.add_api_route(maze.prefix + "/{path:path}", maze.handle, methods=methods, include_in_schema=False)

    @app.middleware("http")
    async def detect_honeytokens(request: Request, call_next):
        haystack = " ".join(
            [request.headers.get("authorization", ""), request.headers.get("x-api-key", ""), str(request.url.query)]
        )
        for token in K.HONEYTOKEN_RE.findall(haystack):
            logger.critical(
                "honeytoken_used %s",
                json.dumps({"ip": client_ip(request), "ua": request.headers.get("user-agent", ""), "method": request.method, "path": request.url.path, "token": token}),
            )
        return await call_next(request)

    logger.info("Partner Hub maze mounted at %s/", maze.prefix)
