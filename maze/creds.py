"""Fake partner credential vault. Every value is a honeytoken bound to the requesting client, so any later
use of one identifies which client harvested it. Prefixes are specific to the maze on purpose so they never
match a real provider's secret-scanning patterns."""

import base64
import hashlib
import hmac
import re
from datetime import datetime, timedelta, timezone

from .content import REGIONS
from .rng import DeterministicRng

PER_PAGE = 24
FIRST_PARTNER_ID = 1001
ENVIRONMENTS = ["production", "staging", "sandbox"]
HONEYTOKEN_RE = re.compile(r"\b(dsp_(?:live|test)_[A-Za-z0-9]{32}|dswh_[A-Za-z0-9]{40}|dsk_[A-Za-z0-9]{24})\b")

_ADJ = [
    "Mallard", "Golden", "Puddle", "Feather", "Quack", "Bayou", "Marsh", "Harbor", "Pond", "Rubber", "Sunny", "Teal",
    "Drake", "Velvet", "Northern", "Lucky", "Bubble", "Coastal", "Prairie", "Royal", "Brisk", "Maple", "Cedar", "Silver",
]
_NOUN = [
    "Duck", "Waddle", "Flock", "Wing", "Bill", "Nest", "Paddle", "Splash", "Decoy", "Gosling", "Plume", "Eider",
    "Wigeon", "Pintail", "Gadwall", "Shoveler", "Merganser", "Bufflehead", "Canvasback", "Scaup",
]
_SUFFIX = ["Supply Co.", "Toys Ltd", "Trading", "Wholesale", "Imports", "Distribution", "Retail Group", "Bath & Co.", "Goods", "Outlet"]
_CITIES = ["Lyon", "Rotterdam", "Austin", "Leeds", "Porto", "Hamburg", "Montréal", "Osaka", "Denver", "Ghent", "Turin", "Bergen"]
_FIRST = ["Camille", "Jonas", "Priya", "Marta", "Kenji", "Elena", "Tom", "Inès", "Lukas", "Sofia", "Omar", "Hannah"]
_LAST = ["Martin", "de Vries", "Patel", "Rossi", "Sato", "Novak", "Walsh", "Moreau", "Becker", "Silva", "Haddad", "Berg"]
_TIERS = ["Starter", "Flock", "Flock", "Enterprise"]
_SCOPES = [
    "catalog:write", "inventory:write", "orders:read", "orders:write", "refunds:write", "payouts:read",
    "webhooks:write", "fulfillment:write", "customers:read", "reports:read",
]
_ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"


def _slugify(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")


def partner(pid: int, seed: str) -> dict:
    rng = DeterministicRng(f"{seed}:partner:{pid}")
    name = f"{rng.choice(_ADJ)} {rng.choice(_NOUN)} {rng.choice(_SUFFIX)}"
    first, last = rng.choice(_FIRST), rng.choice(_LAST)
    domain = _slugify(name.rsplit(" ", 1)[0]).replace("-", "") + rng.choice([".com", ".co", ".eu", ".shop"])
    return {
        "id": pid,
        "name": name,
        "slug": f"{pid}-{_slugify(name)}",
        "tier": rng.choice(_TIERS),
        "city": rng.choice(_CITIES),
        "region": rng.choice(REGIONS),
        "contact": f"{first} {last}",
        "email": f"{_slugify(first)}.{_slugify(last).replace('-', '')}@{domain}",
        "domain": domain,
        "onboarded": datetime(2022, 1, 1, tzinfo=timezone.utc) + timedelta(days=rng.int(0, 1400)),
        "skus": rng.int(12, 4800),
    }


def _token(seed: str, client: str, *parts, length: int) -> str:
    digest = hmac.new(seed.encode(), ":".join([client, *map(str, parts)]).encode(), hashlib.sha512).digest()
    out, n = [], int.from_bytes(digest, "big")
    for _ in range(length):
        n, r = divmod(n, len(_ALNUM))
        out.append(_ALNUM[r])
    return "".join(out)


def client_tag(seed: str, ip: str) -> str:
    return hmac.new(seed.encode(), f"client:{ip}".encode(), hashlib.sha256).hexdigest()[:16]


def env_credentials(p: dict, env: str, seed: str, client: str) -> dict:
    rng = DeterministicRng(f"{seed}:creds:{client}:{p['id']}:{env}")
    live = env == "production"
    keys = []
    for i in range(rng.int(2, 4)):
        created = datetime(2026, 12, 1, tzinfo=timezone.utc) - timedelta(days=rng.int(3, 400))
        keys.append({
            "id": f"key_{_token(seed, client, p['id'], env, 'kid', i, length=12).lower()}",
            "label": rng.choice(["ERP sync", "Shopify bridge", "Warehouse WMS", "CI deploy", "Finance export", "Ops script"]),
            "secret": f"dsp_{'live' if live else 'test'}_{_token(seed, client, p['id'], env, 'key', i, length=32)}",
            "scopes": rng.sample(_SCOPES, rng.int(2, 5)),
            "created": created,
            "last_used": created + timedelta(days=rng.int(0, 3)),
            "status": "active" if i == 0 or rng.chance(60) else "rotating",
        })
    db_user = f"partner_{p['id']}_{env[:4]}"
    sftp_pass = _token(seed, client, p["id"], env, "sftp", length=20)
    db_pass = _token(seed, client, p["id"], env, "db", length=24)
    host_env = "" if live else f".{env}"
    return {
        "env": env,
        "keys": keys,
        "webhook_secret": f"dswh_{_token(seed, client, p['id'], env, 'wh', length=40)}",
        "webhook_url": f"https://hooks.{p['domain']}/example_store/{env}",
        "sftp": {
            "host": f"sftp{host_env}.partners.example-store.invalid",
            "port": 2222,
            "user": f"p{p['id']}",
            "password": sftp_pass,
            "path": f"/inbound/{p['id']}/catalog",
        },
        "database": {
            "dsn": f"postgresql://{db_user}:{db_pass}@pg-partners{host_env}.example-store.invalid:5432/partner_{p['id']}",
            "user": db_user,
            "password": db_pass,
        },
        "signing_key": f"dsk_{_token(seed, client, p['id'], env, 'sign', length=24)}",
        "basic_auth": base64.b64encode(f"p{p['id']}:{sftp_pass}".encode()).decode(),
        "region": p["region"],
    }


def dotenv(p: dict, c: dict) -> str:
    k = c["keys"][0]
    return "\n".join([
        f"# Example Store partner integration — {p['name']} ({c['env']})",
        f"# Issued to {p['contact']} <{p['email']}>. Do not commit.",
        f"PARTNER_ID={p['id']}",
        f"PARTNER_ENV={c['env']}",
        f"PARTNER_REGION={c['region']}",
        f"PARTNER_API_URL=https://partners.example-store.invalid/api/v2",
        f"PARTNER_API_KEY={k['secret']}",
        f"PARTNER_API_KEY_ID={k['id']}",
        f"PARTNER_WEBHOOK_SECRET={c['webhook_secret']}",
        f"PARTNER_SIGNING_KEY={c['signing_key']}",
        f"SFTP_HOST={c['sftp']['host']}",
        f"SFTP_PORT={c['sftp']['port']}",
        f"SFTP_USER={c['sftp']['user']}",
        f"SFTP_PASSWORD={c['sftp']['password']}",
        f"DATABASE_URL={c['database']['dsn']}",
        "",
    ])


def rotations(p: dict, page: int, seed: str, client: str) -> list[dict]:
    """Key rotation history, older on every page, with no last page."""
    rng = DeterministicRng(f"{seed}:rot:{client}:{p['id']}:{page}")
    end = datetime(2026, 12, 1, tzinfo=timezone.utc) - timedelta(days=(page - 1) * 30)
    out = []
    for i in range(PER_PAGE // 2):
        env = rng.choice(ENVIRONMENTS)
        out.append({
            "at": end - timedelta(days=i * 2 + rng.int(0, 1), hours=rng.int(0, 23)),
            "env": env,
            "actor": rng.choice([p["contact"], "partner-rotator", "scim-sync", "ops@example-store.invalid"]),
            "action": rng.choice(["rotated API key", "revoked API key", "issued API key", "rotated webhook secret", "reset SFTP password"]),
            "key_id": f"key_{_token(seed, client, p['id'], 'rot', page, i, length=12).lower()}",
            "secret": f"dsp_{'live' if env == 'production' else 'test'}_{_token(seed, client, p['id'], 'rot', page, i, length=32)}",
        })
    return out


def related_partners(rng: DeterministicRng, seed: str, exclude: int, count: int = 6) -> list[dict]:
    """Partner ids are unbounded, so following these links never runs out."""
    ids, out = {exclude}, []
    while len(out) < count:
        pid = rng.int(FIRST_PARTNER_ID, FIRST_PARTNER_ID + 50_000)
        if pid not in ids:
            ids.add(pid)
            out.append(partner(pid, seed))
    return out
