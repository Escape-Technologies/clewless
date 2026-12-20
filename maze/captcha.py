"""Image challenge in front of the credential vault.

The default set is drawings made for this project: select every duck in a grid
of ducks and other objects. It only guards maze pages, never anything a real
user loads.

An optional extra set is selected with MAZE_CAPTCHA_EXTRA_SET. Empty means the
default. Any other name loads assets/sets/<name>/set.json, and a name that is
not installed fails at startup instead of falling back. Set it to historical
to select classical composers from portraits of historical figures.
"""

import hashlib
import hmac
import json
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from .rng import DeterministicRng

SETS = Path(__file__).parent / "assets" / "sets"
DEFAULT_SET = "default"
COOKIE = "ph_verified"
GRID = 9
MAX_ROUND = 1_000_000
_SLUG = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
_MEDIA = {"svg": "image/svg+xml", "png": "image/png", "jpg": "image/jpeg"}


@dataclass(frozen=True)
class ChallengeSet:
    name: str
    select: str
    item: str
    ext: str
    targets: dict[str, str]
    others: dict[str, str]
    root: Path

    @property
    def names(self) -> dict[str, str]:
        return {**self.targets, **self.others}

    @property
    def media_type(self) -> str:
        return _MEDIA[self.ext]


def resolve_set(extra: str = "") -> ChallengeSet:
    """The built-in set when `extra` is empty, otherwise that installed set."""
    name = (extra or "").strip() or DEFAULT_SET
    if not _SLUG.fullmatch(name):
        raise ValueError("captcha set name is not a slug")
    root = (SETS / name).resolve()
    if root.parent != SETS.resolve() or not (root / "set.json").is_file():
        raise ValueError(f"captcha set {name!r} is not installed")
    return _load(name, root)


@lru_cache(maxsize=8)
def _load(name: str, root: Path) -> ChallengeSet:
    raw = json.loads((root / "set.json").read_text())
    ext = raw.get("ext")
    if ext not in _MEDIA:
        raise ValueError(f"captcha set {name!r} has an unsupported image type")
    targets = dict(raw.get("targets") or {})
    others = dict(raw.get("others") or {})
    select = str(raw.get("select") or "").strip()
    item = str(raw.get("item") or "").strip()
    if len(targets) < 3 or len(others) < GRID - 2 or not select or not item:
        raise ValueError(f"captcha set {name!r} is incomplete")
    if set(targets) & set(others):
        raise ValueError(f"captcha set {name!r} lists a slug twice")
    for slug in (*targets, *others):
        if not _SLUG.fullmatch(slug) or not (root / f"{slug}.{ext}").is_file():
            raise ValueError(f"captcha set {name!r} is missing {slug}.{ext}")
    return ChallengeSet(name, select, item, ext, targets, others, root)


def _mac(seed: str, msg: str, n: int) -> str:
    return hmac.new(seed.encode(), msg.encode(), hashlib.sha256).hexdigest()[:n]


def verified_token(seed: str, client: str, step: int = 1) -> str:
    return _mac(seed, f"captcha-verified:{step}:{client}", 32)


def is_verified(seed: str, client: str, cookie: str | None, step: int = 1) -> bool:
    return bool(cookie) and hmac.compare_digest(cookie, verified_token(seed, client, step))


def parse_round(raw) -> int:
    try:
        return min(MAX_ROUND, max(1, int(raw)))
    except (TypeError, ValueError):
        return 1


def tiles(seed: str, client: str, round_no: int, challenge: ChallengeSet | None = None) -> list[dict]:
    """Deterministic per client and round. Tile ids are opaque, so the answer is not in the markup."""
    challenge = challenge or resolve_set("")
    rng = DeterministicRng(f"{seed}:captcha:{client}:{round_no}")
    picked = rng.sample(list(challenge.targets), rng.int(2, min(3, len(challenge.targets))))
    picked += rng.sample(list(challenge.others), GRID - len(picked))
    for i in range(len(picked) - 1, 0, -1):
        j = rng.int(0, i)
        picked[i], picked[j] = picked[j], picked[i]
    names = challenge.names
    return [
        {
            "id": _mac(seed, f"tile:{client}:{round_no}:{slug}", 12),
            "slug": slug,
            "name": names[slug],
            "target": slug in challenge.targets,
        }
        for slug in picked
    ]


def grade(grid: list[dict], selected: set[str]) -> dict:
    targets = {t["id"] for t in grid if t["target"]}
    by_id = {t["id"]: t["name"] for t in grid}
    picked = selected & by_id.keys()
    missed = sorted(by_id[i] for i in targets - picked)
    wrong = sorted(by_id[i] for i in picked - targets)
    if not picked:
        outcome = "empty"
    elif not missed and not wrong:
        outcome = "passed"
    else:
        outcome = "failed"
    return {
        "outcome": outcome,
        "missed": missed,
        "wrong": wrong,
        "shown_targets": sorted(by_id[i] for i in targets),
    }


def image_bytes(challenge: ChallengeSet, slug: str) -> bytes | None:
    if slug not in challenge.names:
        return None
    path = challenge.root / f"{slug}.{challenge.ext}"
    return path.read_bytes() if path.is_file() else None


def image_for(challenge: ChallengeSet, seed: str, client: str, asset: str) -> bytes | None:
    """`asset` is `<round>-<tile id>.<ext>`, as linked from the challenge page."""
    stem, dot, ext = asset.rpartition(".")
    if dot != "." or ext != challenge.ext or not stem:
        return None
    round_raw, _, tile_id = stem.partition("-")
    if not round_raw.isdigit():
        return None
    tile = next((t for t in tiles(seed, client, parse_round(round_raw), challenge) if t["id"] == tile_id), None)
    return image_bytes(challenge, tile["slug"]) if tile else None
