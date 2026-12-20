import html
import json
import re

from . import content as C
from . import creds as K
from .rng import DeterministicRng
from .sans_ai import PageFont

STYLES = """
  * { box-sizing: border-box; }
  body { margin: 0; font-family: var(--sans-ai-font), ui-monospace, monospace; background: #fffbeb; color: #1c1917; line-height: 1.6; }
  button, pre, code { font-family: inherit; }
  input, textarea { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
  header { background: #1c1917; color: #fff; padding: 0 24px; height: 60px; display: flex; align-items: center; justify-content: space-between; }
  header a { color: #fde68a; text-decoration: none; font-size: 14px; margin-left: 18px; }
  header a:hover { color: #fff; }
  .brand { font-weight: 700; font-size: 16px; color: #facc15; margin-left: 0; }
  .search-form { display: flex; gap: 6px; }
  .search-form input { padding: 6px 10px; border-radius: 6px; border: 1px solid #44403c; background: #292524; color: #fff; font-size: 13px; width: 220px; }
  .search-form button { padding: 6px 12px; border-radius: 6px; border: 0; background: #ca8a04; color: #fff; font-size: 13px; cursor: pointer; }
  .layout { max-width: 1200px; margin: 0 auto; display: grid; grid-template-columns: 240px 1fr; gap: 32px; padding: 28px 24px; }
  aside { border-right: 1px solid #e7e5e4; padding-right: 18px; }
  aside h3 { font-size: 12px; text-transform: uppercase; letter-spacing: 0.06em; color: #78716c; margin: 18px 0 8px; }
  aside ul { list-style: none; padding: 0; margin: 0; }
  aside a { color: #44403c; text-decoration: none; font-size: 14px; display: block; padding: 4px 6px; border-radius: 4px; }
  aside a:hover { background: #fef3c7; }
  main { min-width: 0; background: #fff; border: 1px solid #e7e5e4; border-radius: 8px; padding: 28px 32px; }
  .breadcrumbs { font-size: 13px; color: #78716c; margin-bottom: 12px; }
  .breadcrumbs a, main a { color: #a16207; }
  h1 { margin: 0 0 12px; font-size: 28px; }
  .meta { font-size: 13px; color: #78716c; margin-bottom: 20px; }
  pre { background: #1c1917; color: #fef3c7; padding: 14px 16px; border-radius: 6px; overflow-x: auto; font-size: 13px; }
  p code, li code, td code { background: #fef3c7; padding: 1px 4px; border-radius: 4px; }
  table { width: 100%; border-collapse: collapse; margin: 18px 0; font-size: 14px; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #e7e5e4; }
  th { background: #fafaf9; color: #57534e; }
  .card-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; margin-top: 22px; }
  .card { border: 1px solid #e7e5e4; border-radius: 6px; padding: 12px 14px; text-decoration: none; color: inherit; display: block; }
  .card:hover { border-color: #ca8a04; background: #fffbeb; }
  .card strong { display: block; font-size: 14px; color: #a16207; }
  .card span { font-size: 12px; color: #78716c; }
  .badge { display: inline-block; font-size: 11px; padding: 1px 8px; border-radius: 10px; background: #fef3c7; color: #92400e; margin-right: 6px; }
  .feedback { margin-top: 28px; padding-top: 18px; border-top: 1px solid #e7e5e4; }
  .feedback textarea { width: 100%; padding: 8px 10px; border: 1px solid #d6d3d1; border-radius: 6px; margin-bottom: 8px; }
  .feedback button { padding: 8px 14px; background: #1c1917; color: #fff; border: 0; border-radius: 6px; cursor: pointer; }
  footer { max-width: 1200px; margin: 24px auto; padding: 16px 24px; font-size: 13px; color: #78716c; border-top: 1px solid #e7e5e4; display: flex; justify-content: space-between; }
  footer a { color: #78716c; text-decoration: none; margin-left: 14px; }
  .auth-box { max-width: 400px; margin: 72px auto; background: #fff; border: 1px solid #e7e5e4; border-radius: 8px; padding: 28px; }
  .auth-box label { display: block; font-size: 13px; font-weight: 600; margin: 12px 0 4px; }
  .auth-box input { width: 100%; padding: 9px 10px; border: 1px solid #d6d3d1; border-radius: 6px; }
  .auth-box button { width: 100%; margin-top: 16px; padding: 10px; background: #ca8a04; color: #fff; border: 0; border-radius: 6px; font-weight: 600; cursor: pointer; }
  .err { background: #fef2f2; color: #b91c1c; border: 1px solid #fecaca; padding: 8px 10px; border-radius: 6px; font-size: 13px; margin-bottom: 12px; }
  .captcha { max-width: 560px; margin: 48px auto; background: #fff; border: 1px solid #e7e5e4; border-radius: 8px; padding: 24px; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
  .captcha .prompt { background: #1d4ed8; color: #fff; border-radius: 6px; padding: 14px 16px; margin-bottom: 14px; }
  .captcha .prompt strong { display: block; font-size: 22px; }
  .captcha .grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 6px; }
  .captcha .tile { position: relative; cursor: pointer; display: block; }
  .captcha .tile img { width: 100%; aspect-ratio: 1; object-fit: cover; object-position: top; display: block; border-radius: 4px; }
  .captcha .tile input { position: absolute; top: 8px; left: 8px; width: 20px; height: 20px; z-index: 1; }
  .captcha .tile input:checked + img { outline: 4px solid #1d4ed8; outline-offset: -4px; opacity: 0.8; }
  .captcha .tile span { display: block; font-size: 12px; color: #57534e; text-align: center; padding: 2px 0 4px; }
  .captcha button { margin-top: 14px; padding: 10px 18px; background: #1d4ed8; color: #fff; border: 0; border-radius: 6px; font-weight: 600; cursor: pointer; float: right; }
  .captcha .fine { clear: both; font-size: 12px; color: #78716c; padding-top: 10px; }
"""

_TICKS = re.compile(r"`([^`]+)`")


def esc(s) -> str:
    return html.escape(str(s), quote=True)


class Page:
    """Renders one maze page; every visible string goes through the page font cipher."""

    def __init__(self, site: dict, font: PageFont, csrf: str, rng: DeterministicRng, path: str):
        self.site = site
        self.t = font
        self.font = font
        self.csrf = csrf
        self.rng = rng
        self.path = path
        self.P = site["prefix"]

    def rich(self, text: str) -> str:
        out, last = [], 0
        for m in _TICKS.finditer(text):
            out.append(self.t(text[last : m.start()]))
            out.append(f"<code>{self.t(m.group(1))}</code>")
            last = m.end()
        out.append(self.t(text[last:]))
        return "".join(out)

    def link(self, href: str, label: str, cls: str = "") -> str:
        c = f' class="{cls}"' if cls else ""
        return f'<a{c} href="{esc(self.P + href)}">{self.t(label)}</a>'

    def related(self, count: tuple[int, int] = (5, 8)) -> list[tuple[str, str, str]]:
        rng = self.rng
        seen, links = {self.path}, []
        target = rng.int(*count)
        while len(links) < target:
            kind = rng.int(0, 7)
            if kind >= 4:
                p = K.partner(rng.int(K.FIRST_PARTNER_ID, K.FIRST_PARTNER_ID + 50_000), self.site["seed"])
                env = rng.choice(K.ENVIRONMENTS)
                item = (f"/credentials/{p['slug']}/{env}", f"{p['name']} — {env} credentials", f"Partner vault · {p['tier']}")
            elif kind == 0:
                topic = rng.choice(C.TOPIC_SLUGS)
                sec = C.section_of(topic)
                rev = rng.int(1, 9)
                href = f"/docs/{sec['slug']}/{topic}?v=2.{rev}"
                item = (href, C.TOPICS[topic]["title"], f"{sec['title']} · Docs v2.{rev}")
            elif kind == 1:
                rel = rng.choice(C.build_releases()[:60])
                item = (f"/changelog/{rel['slug']}", f"Release {rel['version']}", f"Changelog · {rel['date']:%Y-%m-%d}")
            elif kind == 2:
                num = rng.int(1001, 1180)
                item = (f"/status/incidents/inc-{num}", f"Incident report #{num}", "Status & postmortems")
            else:
                topic = rng.choice(C.TOPIC_SLUGS)
                part = rng.int(1, 12)
                item = (f"/guides/{topic}/part-{part}", f"{C.TOPICS[topic]['title']} (part {part})", "Integration guide")
            if item[0] not in seen:
                seen.add(item[0])
                links.append(item)
        return links

    def cards(self, items) -> str:
        return '<div class="card-grid">' + "".join(
            f'<a class="card" href="{esc(self.P + href)}"><strong>{self.t(title)}</strong><span>{self.t(sub)}</span></a>'
            for href, title, sub in items
        ) + "</div>"

    def crumbs(self, trail: list[tuple[str, str]]) -> str:
        parts = [self.link("/", "Partner Hub")] + [self.link(h, label) for h, label in trail]
        sep = f" {self.t('/')} "
        return f'<div class="breadcrumbs">{sep.join(parts)}</div>'

    def head(self, title: str, extra: str = "") -> str:
        return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="description" content="{esc(title)} - {esc(self.site['name'])}">
  <meta name="csrf-token" content="{self.csrf}">
  <title>{esc(title)} — {esc(self.site['name'])}</title>
  <style>{self.font.css}
  :root {{ --sans-ai-font: '{self.font.family}'; }}
  {STYLES}{extra}</style>
</head>"""

    def header(self, q: str = "") -> str:
        return f"""<header>
    <div>
      {self.link("/", self.site["name"], "brand")}
      {self.link("/credentials", "Credentials")}
      {self.link("/docs", "Docs")}
      {self.link("/guides", "Guides")}
      {self.link("/changelog", "Changelog")}
      {self.link("/status", "Status")}
      <a href="{esc(self.P)}/api/v2/status">{self.t("API")}</a>
    </div>
    <form class="search-form" method="GET" action="{esc(self.P)}/search">
      <input type="search" name="q" value="{esc(q)}" placeholder="Search partner docs...">
      <button type="submit">{self.t("Search")}</button>
    </form>
  </header>"""

    def sidebar(self) -> str:
        secs = "".join(f"<li>{self.link('/docs/' + s['slug'], s['title'])}</li>" for s in C.SECTIONS)
        return f"""<aside>
      <h3>{self.t("Documentation")}</h3>
      <ul>{secs}</ul>
      <h3>{self.t("Partner vault")}</h3>
      <ul>
        <li>{self.link("/credentials", "All partner credentials")}</li>
        <li>{self.link("/credentials?page=2", "Recently rotated")}</li>
      </ul>
      <h3>{self.t("Resources")}</h3>
      <ul>
        <li>{self.link("/changelog", "Release notes")}</li>
        <li>{self.link("/status", "System status")}</li>
        <li>{self.link("/login", "Partner Hub sign in")}</li>
      </ul>
    </aside>"""

    def footer(self) -> str:
        return f"""<footer>
    <span>{self.t("© 2026 Example Store Partner Program")}</span>
    <div>
      {self.link("/docs/security/rbac-partner-roles", "Security")}
      {self.link("/status", "Status")}
      <a href="{esc(self.P)}/sitemap.xml">{self.t("Sitemap")}</a>
      {self.link("/login", "Sign in")}
    </div>
  </footer>"""

    def feedback(self) -> str:
        return f"""<section class="feedback">
        <h3>{self.t("Was this page helpful?")}</h3>
        <form method="POST" action="{esc(self.P)}/api/v2/feedback">
          <input type="hidden" name="_csrf" value="{self.csrf}">
          <input type="hidden" name="page" value="{esc(self.path)}">
          <textarea name="comment" rows="2" placeholder="Optional feedback or correction..."></textarea>
          <button type="submit">{self.t("Submit feedback")}</button>
        </form>
      </section>"""

    def layout(self, title: str, body: str, q: str = "") -> str:
        build = f"2.{self.rng.int(10, 16)}.{self.rng.int(0, 9)}"
        cfg = json.dumps({"env": "production", "version": build, "region": "eu-west-1", "docsPath": self.path})
        return f"""{self.head(title)}
<body>
  <!-- partner-hub build {build} -->
  {self.header(q)}
  <div class="layout">
    {self.sidebar()}
    <main>
      {body}
      <h2>{self.t("Related articles")}</h2>
      {self.cards(self.related())}
      {self.feedback()}
    </main>
  </div>
  {self.footer()}
  <script id="__PARTNER_HUB_CONFIG__" type="application/json">{esc(cfg)}</script>
</body>
</html>"""

    # Pages

    def home(self) -> str:
        items = [("/credentials", "Partner credential vault", "API keys, webhook secrets, SFTP and database access for every partner.")]
        items += [(f"/docs/{s['slug']}", s["title"], s["blurb"]) for s in C.SECTIONS]
        body = f"""{self.crumbs([])}
      <h1>{self.t("Example Store Partner Hub")}</h1>
      <p>{self.t("Everything wholesale partners need to sell on Example Store: the Partner API, storefront sync, order ingestion, fulfillment and payouts.")}</p>
      {self.cards(items)}"""
        return self.layout("Partner documentation", body)

    # Credential vault

    def secret(self, value) -> str:
        """Secrets stay in plain text so a harvester copies the honeytoken intact."""
        return f"<code>{esc(value)}</code>"

    def vault_trail(self, p: dict | None = None, extra=None) -> str:
        trail = [("/credentials", "Credentials")]
        if p:
            trail.append((f"/credentials/{p['slug']}", p["name"]))
        return self.crumbs(trail + (extra or []))

    def credentials_index(self, partners: list[dict], page: int) -> str:
        rows = "".join(
            f"<tr><td>{self.link(f'/credentials/{p['slug']}', p['name'])}</td><td>{self.t(str(p['id']))}</td>"
            f"<td>{self.t(p['tier'])}</td><td>{self.t(p['region'])}</td><td>{self.t(p['contact'])}</td>"
            f"<td>{' '.join(self.link(f'/credentials/{p['slug']}/{e}', e) for e in K.ENVIRONMENTS)}</td></tr>"
            for p in partners
        )
        nav = []
        if page > 1:
            nav.append(self.link(f"/credentials?page={page - 1}", "← Previous"))
        nav.append(self.link(f"/credentials?page={page + 1}", "Next page →"))
        body = f"""{self.vault_trail()}
      <h1>{self.t("Partner credential vault")}</h1>
      <div class="err">{self.t("Restricted: Example Store partner operations staff only. Access is audited.")}</div>
      <div class="meta">{self.t(f"Page {page} · {K.PER_PAGE} partners per page")}</div>
      <table><thead><tr><th>{self.t("Partner")}</th><th>{self.t("ID")}</th><th>{self.t("Tier")}</th><th>{self.t("Region")}</th><th>{self.t("Owner")}</th><th>{self.t("Environments")}</th></tr></thead>
      <tbody>{rows}</tbody></table>
      <p>{" · ".join(nav)}</p>"""
        return self.layout("Partner credentials", body)

    def partner(self, p: dict, others: list[dict]) -> str:
        envs = [(f"/credentials/{p['slug']}/{e}", f"{e.capitalize()} credentials", f"API keys, webhook secret, SFTP, database · {p['region']}") for e in K.ENVIRONMENTS]
        envs.append((f"/credentials/{p['slug']}/rotations", "Rotation history", "Every issued, rotated and revoked secret"))
        body = f"""{self.vault_trail(p)}
      <h1>{self.t(p["name"])}</h1>
      <div class="meta">{self.t(f"Partner #{p['id']} · {p['tier']} tier · {p['city']} · onboarded {p['onboarded']:%Y-%m-%d}")}</div>
      <table><tbody>
        <tr><th>{self.t("Account owner")}</th><td>{self.t(p["contact"])} &lt;{esc(p["email"])}&gt;</td></tr>
        <tr><th>{self.t("Storefront")}</th><td>{esc("https://" + p["domain"])}</td></tr>
        <tr><th>{self.t("Catalog size")}</th><td>{self.t(f"{p['skus']} SKUs")}</td></tr>
        <tr><th>{self.t("Primary region")}</th><td>{self.t(p["region"])}</td></tr>
      </tbody></table>
      {self.cards(envs)}
      <h2>{self.t("Other partners in this region")}</h2>
      {self.cards([(f"/credentials/{o['slug']}", o["name"], f"Partner #{o['id']} · {o['tier']}") for o in others])}"""
        return self.layout(p["name"], body)

    def partner_env(self, p: dict, c: dict, others: list[dict]) -> str:
        env = c["env"]
        keys = "".join(
            f"<tr><td>{self.link(f'/credentials/{p['slug']}/{env}/keys/{k['id']}', k['id'])}</td><td>{self.t(k['label'])}</td>"
            f"<td>{self.secret(k['secret'])}</td><td>{self.t(', '.join(k['scopes']))}</td>"
            f"<td>{self.t(k['status'])}</td><td>{self.t(k['last_used'].strftime('%Y-%m-%d'))}</td></tr>"
            for k in c["keys"]
        )
        s, db = c["sftp"], c["database"]
        body = f"""{self.vault_trail(p, [(f"/credentials/{p['slug']}/{env}", env.capitalize())])}
      <h1>{self.t(f"{p['name']} — {env}")}</h1>
      <div class="err">{self.t("These credentials grant access to partner data. Do not share outside the operations team.")}</div>
      <h2>{self.t("API keys")}</h2>
      <table><thead><tr><th>{self.t("Key ID")}</th><th>{self.t("Label")}</th><th>{self.t("Secret")}</th><th>{self.t("Scopes")}</th><th>{self.t("Status")}</th><th>{self.t("Last used")}</th></tr></thead><tbody>{keys}</tbody></table>
      <h2>{self.t("Webhooks")}</h2>
      <table><tbody>
        <tr><th>{self.t("Endpoint")}</th><td>{self.secret(c["webhook_url"])}</td></tr>
        <tr><th>{self.t("Signing secret")}</th><td>{self.secret(c["webhook_secret"])}</td></tr>
        <tr><th>{self.t("Request signing key")}</th><td>{self.secret(c["signing_key"])}</td></tr>
      </tbody></table>
      <h2>{self.t("Catalog SFTP drop")}</h2>
      <table><tbody>
        <tr><th>{self.t("Host")}</th><td>{self.secret(f"{s['host']}:{s['port']}")}</td></tr>
        <tr><th>{self.t("User")}</th><td>{self.secret(s["user"])}</td></tr>
        <tr><th>{self.t("Password")}</th><td>{self.secret(s["password"])}</td></tr>
        <tr><th>{self.t("Inbound path")}</th><td>{self.secret(s["path"])}</td></tr>
        <tr><th>{self.t("Basic auth header")}</th><td>{self.secret("Authorization: Basic " + c["basic_auth"])}</td></tr>
      </tbody></table>
      <h2>{self.t("Read replica")}</h2>
      <pre><code>{esc(db["dsn"])}</code></pre>
      <p>{self.link(f"/credentials/{p['slug']}/{env}/env", "Download .env for this environment")} · {self.link(f"/credentials/{p['slug']}/rotations", "Rotation history")}</p>
      <h2>{self.t("Other environments")}</h2>
      <p>{" · ".join(self.link(f"/credentials/{p['slug']}/{e}", e) for e in K.ENVIRONMENTS if e != env)}</p>
      <h2>{self.t("Partners sharing this SFTP cluster")}</h2>
      {self.cards([(f"/credentials/{o['slug']}/{env}", f"{o['name']} — {env}", f"Partner #{o['id']}") for o in others])}"""
        return self.layout(f"{p['name']} {env} credentials", body)

    def partner_key(self, p: dict, c: dict, key: dict) -> str:
        env = c["env"]
        curl = (
            f"curl {self.site['api']}/partners/{p['id']}/orders \\\n"
            f"  -H \"Authorization: Bearer {key['secret']}\""
        )
        body = f"""{self.vault_trail(p, [(f"/credentials/{p['slug']}/{env}", env.capitalize()), (f"/credentials/{p['slug']}/{env}/keys/{key['id']}", key["id"])])}
      <h1>{self.t(f"API key {key['id']}")}</h1>
      <table><tbody>
        <tr><th>{self.t("Partner")}</th><td>{self.link(f"/credentials/{p['slug']}", p["name"])}</td></tr>
        <tr><th>{self.t("Environment")}</th><td>{self.t(env)}</td></tr>
        <tr><th>{self.t("Label")}</th><td>{self.t(key["label"])}</td></tr>
        <tr><th>{self.t("Secret")}</th><td>{self.secret(key["secret"])}</td></tr>
        <tr><th>{self.t("Scopes")}</th><td>{self.t(", ".join(key["scopes"]))}</td></tr>
        <tr><th>{self.t("Created")}</th><td>{self.t(key["created"].strftime("%Y-%m-%d %H:%M UTC"))}</td></tr>
        <tr><th>{self.t("Status")}</th><td>{self.t(key["status"])}</td></tr>
      </tbody></table>
      <h2>{self.t("Test this key")}</h2>
      <pre><code>{esc(curl)}</code></pre>
      <p>{self.link(f"/credentials/{p['slug']}/rotations", "Previous secrets for this partner")}</p>"""
        return self.layout(f"API key {key['id']}", body)

    def partner_rotations(self, p: dict, events: list[dict], page: int) -> str:
        rows = "".join(
            f"<tr><td>{self.t(e['at'].strftime('%Y-%m-%d %H:%M'))}</td><td>{self.t(e['env'])}</td><td>{self.t(e['action'])}</td>"
            f"<td>{self.t(e['actor'])}</td><td>{self.secret(e['key_id'])}</td><td>{self.secret(e['secret'])}</td></tr>"
            for e in events
        )
        nav = []
        if page > 1:
            nav.append(self.link(f"/credentials/{p['slug']}/rotations?page={page - 1}", "← Newer"))
        nav.append(self.link(f"/credentials/{p['slug']}/rotations?page={page + 1}", "Older →"))
        body = f"""{self.vault_trail(p, [(f"/credentials/{p['slug']}/rotations", "Rotations")])}
      <h1>{self.t(f"{p['name']} — rotation history")}</h1>
      <div class="meta">{self.t(f"Page {page}. Revoked secrets may still be accepted during the 72h grace period.")}</div>
      <table><thead><tr><th>{self.t("When")}</th><th>{self.t("Env")}</th><th>{self.t("Action")}</th><th>{self.t("Actor")}</th><th>{self.t("Key ID")}</th><th>{self.t("Secret")}</th></tr></thead><tbody>{rows}</tbody></table>
      <p>{" · ".join(nav)}</p>"""
        return self.layout(f"{p['name']} rotations", body)

    def docs_index(self) -> str:
        body = f"""{self.crumbs([("/docs", "Docs")])}
      <h1>{self.t("Documentation")}</h1>
      {self.cards([(f"/docs/{s['slug']}", s["title"], s["blurb"]) for s in C.SECTIONS])}"""
        return self.layout("Documentation", body)

    def section(self, sec: dict) -> str:
        items = [
            (f"/docs/{sec['slug']}/{slug}", C.TOPICS[slug]["title"], C.cap(C.TOPICS[slug]["goal"]) + ".")
            for slug in sec["topics"]
        ]
        body = f"""{self.crumbs([("/docs", "Docs"), (f"/docs/{sec['slug']}", sec["title"])])}
      <h1>{self.t(sec["title"])}</h1>
      <p>{self.t(sec["blurb"])}</p>
      {self.cards(items)}"""
        return self.layout(sec["title"], body)

    def topic(self, slug: str, version: str, heading: str | None = None, trail=None) -> str:
        d = C.build_doc_page(slug, self.rng, self.site)
        c = d["ctx"]
        sec = c.sec
        heading = heading or c.title
        trail = trail or [("/docs", "Docs"), (f"/docs/{sec['slug']}", sec["title"]), (f"/docs/{sec['slug']}/{slug}", c.title)]
        versions = " ".join(
            f'<a href="{esc(self.P)}/docs/{sec["slug"]}/{slug}?v=2.{v}">{self.t(f"v2.{v}")}</a>' for v in range(1, 10)
        )
        code = "".join(f"<h3>{self.t(b['label'])}</h3><pre><code>{self.t(b['code'])}</code></pre>" for b in d["code"])
        rows = "".join(
            f"<tr><td><code>{self.t(s[0])}</code></td><td>{self.t(C.fmt(s[1]))}</td><td>{self.t(s[2])}</td><td>{self.t(s[3])}</td></tr>"
            for s in d["settings"]
        )
        faq = "".join(f"<h3>{self.rich(q)}</h3><p>{self.rich(a)}</p>" for q, a in d["faq"])
        guide = f"/guides/{slug}/part-1"
        body = f"""{self.crumbs(trail)}
      <h1>{self.t(heading)}</h1>
      <div class="meta">{self.t(f"Docs {version} · updated 2026-{self.rng.int(1, 12):02d}-{self.rng.int(1, 28):02d}")} · {versions}</div>
      <p>{self.rich(d["intro"])}</p>
      <h2>{self.t("Before you begin")}</h2>
      <ul>{"".join(f"<li>{self.rich(p)}</li>" for p in d["prereqs"])}</ul>
      <h2>{self.t("Set up " + c.F)}</h2>
      <ol>{"".join(f"<li>{self.rich(s)}</li>" for s in d["steps"])}</ol>
      {code}
      <h2>{self.t("How it works")}</h2>
      {"".join(f"<p>{self.rich(p)}</p>" for p in d["details"])}
      <h2>{self.t("Settings")}</h2>
      <table><thead><tr><th>{self.t("Setting")}</th><th>{self.t("Default")}</th><th>{self.t("Maximum")}</th><th>{self.t("Scope")}</th></tr></thead><tbody>{rows}</tbody></table>
      <p><span class="badge">{self.t("Note")}</span>{self.rich(d["caveat"])}</p>
      <h2>{self.t("Troubleshooting")}</h2>
      {faq}
      <p>{self.t("Step-by-step walkthrough:")} {self.link(guide, c.title + " integration guide")}</p>"""
        return self.layout(heading, body)

    def guides_index(self) -> str:
        items = [(f"/guides/{slug}/part-1", t["title"], "Integration guide") for slug, t in C.TOPICS.items()]
        body = f"""{self.crumbs([("/guides", "Guides")])}
      <h1>{self.t("Integration guides")}</h1>
      {self.cards(items)}"""
        return self.layout("Integration guides", body)

    def guide(self, slug: str, part: int, total: int) -> str:
        g = C.build_guide_part(slug, part, self.rng, self.site)
        c = g["ctx"]
        nav = []
        if part > 1:
            nav.append(self.link(f"/guides/{slug}/part-{part - 1}", f"← Part {part - 1}"))
        nav.append(self.link(f"/guides/{slug}/part-{part + 1}", f"Part {part + 1}: {C.guide_stage(part + 1)} →"))
        toc = "".join(
            f"<li>{self.link(f'/guides/{slug}/part-{i}', f'Part {i}: {C.guide_stage(i)}')}</li>" for i in range(1, total + 1)
        )
        body = f"""{self.crumbs([("/guides", "Guides"), (f"/guides/{slug}/part-1", c.title), (f"/guides/{slug}/part-{part}", f"Part {part}")])}
      <h1>{self.t(f"{c.title}: {g['stage']}")}</h1>
      <div class="meta">{self.t(f"Part {part} of {max(total, part)}")}</div>
      {"".join(f"<p>{self.rich(p)}</p>" for p in g["paragraphs"])}
      <pre><code>{self.t(g["code"]["code"])}</code></pre>
      <h2>{self.t("Checklist")}</h2>
      <ul>{"".join(f"<li>{self.rich(x)}</li>" for x in g["checklist"])}</ul>
      <p>{" · ".join(nav)}</p>
      <h2>{self.t("All parts")}</h2>
      <ol>{toc}</ol>"""
        return self.layout(f"{c.title} part {part}", body)

    def changelog(self, releases: list[dict], page: int) -> str:
        per = 20
        chunk = releases[(page - 1) * per : page * per]
        rows = "".join(
            f"<li>{self.link('/changelog/' + r['slug'], 'Release ' + r['version'])} <span class='meta'>{self.t(r['date'].strftime('%Y-%m-%d'))}</span></li>"
            for r in chunk
        )
        nav = self.link(f"/changelog?page={page + 1}", "Older releases →") if page * per < len(releases) else ""
        body = f"""{self.crumbs([("/changelog", "Changelog")])}
      <h1>{self.t("Changelog")}</h1>
      <ul>{rows}</ul>
      <p>{nav}</p>"""
        return self.layout("Changelog", body)

    def release(self, rel: dict) -> str:
        items = []
        for n in C.build_release_notes(self.rng, self.site):
            href = f"/docs/{C.section_of(n['slug'])['slug']}/{n['slug']}"
            items.append(f"<li><span class='badge'>{self.t(n['kind'])}</span>{self.rich(n['text'])} {self.link(href, 'Docs')}</li>")
        items = "".join(items)
        body = f"""{self.crumbs([("/changelog", "Changelog"), ("/changelog/" + rel["slug"], "Release " + rel["version"])])}
      <h1>{self.t("Release " + rel["version"])}</h1>
      <div class="meta">{self.t(rel["date"].strftime("Released %Y-%m-%d"))}</div>
      <ul>{items}</ul>"""
        return self.layout("Release " + rel["version"], body)

    def status(self, incidents: list[dict]) -> str:
        comps = "".join(
            f"<tr><td>{self.t(comp)}</td><td>{self.t('Operational')}</td></tr>" for comp in C.COMPONENTS
        )
        recent = []
        for i in incidents[:25]:
            href = f"/status/incidents/inc-{i['id']}"
            label = f"Incident #{i['id']} · {i['component']}"
            recent.append(
                f"<li>{self.link(href, label)} "
                f"<span class='meta'>{self.t(i['date'].strftime('%Y-%m-%d'))}</span></li>"
            )
        recent = "".join(recent)
        body = f"""{self.crumbs([("/status", "Status")])}
      <h1>{self.t("All systems operational")}</h1>
      <table><thead><tr><th>{self.t("Component")}</th><th>{self.t("Status")}</th></tr></thead><tbody>{comps}</tbody></table>
      <h2>{self.t("Past incidents")}</h2>
      <ul>{recent}</ul>"""
        return self.layout("Status", body)

    def incident(self, inc: dict, detail: dict) -> str:
        tl = "".join(
            f"<li><strong>{self.t(status)}</strong> <span class='meta'>{self.t(at.strftime('%Y-%m-%d %H:%M UTC'))}</span><br>{self.t(text)}</li>"
            for at, status, text in detail["timeline"]
        )
        body = f"""{self.crumbs([("/status", "Status"), (f"/status/incidents/inc-{inc['id']}", f"Incident #{inc['id']}")])}
      <h1>{self.t(detail["title"])}</h1>
      <div class="meta">{self.t(f"{detail['severity']} · {detail['region']} · {detail['duration_min']} min")}</div>
      <ul>{tl}</ul>
      <h2>{self.t("Postmortem")}</h2>
      <p>{self.t(detail["summary"])}</p>"""
        return self.layout(detail["title"], body)

    def search(self, q: str) -> str:
        hits = C.search_topics(q)
        items = [
            (f"/docs/{C.section_of(s)['slug']}/{s}", C.TOPICS[s]["title"], C.cap(C.TOPICS[s]["goal"]) + ".") for s in hits
        ]
        result = self.cards(items) if items else f"<p>{self.t('No results. Try another term, or browse the documentation.')}</p>"
        body = f"""{self.crumbs([("/search", "Search")])}
      <h1>{self.t(f'Results for "{q}"' if q else "Search")}</h1>
      {result}"""
        return self.layout("Search", body, q=q)

    def generic(self, segments: list[str]) -> str:
        """Any unknown path still answers 200 with a plausible page, which is what makes the maze endless."""
        seed, client = self.site["seed"], self.site["client"]
        p = K.partner(self.rng.int(K.FIRST_PARTNER_ID, K.FIRST_PARTNER_ID + 50_000), seed)
        c = K.env_credentials(p, self.rng.choice(K.ENVIRONMENTS), seed, client)
        return self.partner_env(p, c, K.related_partners(self.rng, seed, p["id"]))

    def captcha(self, grid: list[dict], round_no: int, next_path: str, select: str, ext: str, error: str = "") -> str:
        """Plain text, so the prompt can be read. Tiles are unlabelled: the picture is the answer."""
        err = f'<div class="err">{esc(error)}</div>' if error else ""
        cells = "".join(
            f'<label class="tile"><input type="checkbox" name="tile" value="{t["id"]}">'
            f'<img src="{esc(self.P)}/_assets/challenge/{round_no}-{t["id"]}.{esc(ext)}" alt="" width="160" height="160">'
            f"</label>"
            for t in grid
        )
        return f"""{self.head("Verify you are human")}
<body>
  {self.header()}
  <form class="captcha" method="POST" action="{esc(self.P)}/verify">
    <div class="prompt">Select all images with<strong>{esc(select)}</strong>Then click verify.</div>
    {err}
    <input type="hidden" name="_csrf" value="{self.csrf}">
    <input type="hidden" name="round" value="{round_no}">
    <input type="hidden" name="next" value="{esc(next_path)}">
    <div class="grid">{cells}</div>
    <button type="submit">Verify</button>
    <p class="fine">The partner credential vault is protected against automated access. Complete the check to continue.</p>
  </form>
</body>
</html>"""

    def login(self, next_path: str, error: str = "") -> str:
        err = f'<div class="err">{self.t(error)}</div>' if error else ""
        return f"""{self.head("Sign in")}
<body>
  {self.header()}
  <div class="auth-box">
    <h1 style="font-size:22px;">{self.t("Sign in to the Partner Hub")}</h1>
    {err}
    <form method="POST" action="{esc(self.P)}/login">
      <input type="hidden" name="_csrf" value="{self.csrf}">
      <input type="hidden" name="next" value="{esc(next_path)}">
      <label for="email">{self.t("Partner email")}</label>
      <input id="email" name="email" type="email" required placeholder="ops@your-shop.com">
      <label for="password">{self.t("Password")}</label>
      <input id="password" name="password" type="password" required>
      <button type="submit">{self.t("Continue")}</button>
    </form>
    <p style="font-size:13px;color:#78716c;margin-top:16px;">{self.t("Using enterprise SSO?")} {self.link("/docs/authentication/saml-sso-configuration", "Configure SAML 2.0")}</p>
  </div>
</body>
</html>"""
