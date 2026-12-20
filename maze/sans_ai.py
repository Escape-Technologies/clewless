"""Per-page scrambled font: the HTML holds a substitution cipher of the text and the font maps it
back to the right glyphs, so humans read the page while text extraction gets gibberish."""

import hashlib
import html
import io
import re
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path

from fontTools import subset
from fontTools.ttLib import TTFont

from .rng import DeterministicRng

BASE_FONT_PATH = Path(__file__).parent / "assets" / "Inconsolata-Regular.ttf"
# Name ids that present the family. The served file is a scrambled subset, so it
# does not keep the upstream family name. The file on disk is unmodified.
_FAMILY_NAME_IDS = {1, 3, 4, 6}
SCRAMBLE_CHARS = [chr(c) for c in range(33, 127)]
FONT_ID_RE = re.compile(r"^[a-z0-9]{12}$")
MAX_CACHED_FONTS = 256

_base_font: TTFont | None = None
_glyph_for_char: dict[str, str] = {}
_font_cache: "OrderedDict[str, bytes]" = OrderedDict()


def _load_base_font() -> TTFont:
    global _base_font
    if _base_font is None:
        font = TTFont(str(BASE_FONT_PATH))
        options = subset.Options()
        options.layout_features = []
        options.hinting = False
        options.name_IDs = ["*"]
        options.drop_tables += ["bdat", "bloc", "EBDT", "EBLC", "EBSC"]
        subsetter = subset.Subsetter(options=options)
        subsetter.populate(unicodes=range(32, 127))
        subsetter.subset(font)
        cmap = font.getBestCmap()
        _glyph_for_char.update({chr(code): name for code, name in cmap.items()})
        _present_as_partner(font)
        _base_font = font
    return _base_font


def _present_as_partner(font: TTFont) -> None:
    table = font["name"]
    for rec in list(table.names):
        if rec.nameID not in _FAMILY_NAME_IDS:
            continue
        text = rec.toUnicode()
        cleaned = (
            text.replace("Inconsolata-Regular", "PartnerMono-Regular")
            .replace("Inconsolata Regular", "Partner Mono Regular")
            .replace("Inconsolata", "Partner Mono")
        )
        if cleaned != text:
            table.setName(cleaned, rec.nameID, rec.platformID, rec.platEncID, rec.langID)


def _derange(chars: list[str], rng: DeterministicRng) -> list[str]:
    out = chars[:]
    for i in range(len(out) - 1, 0, -1):
        j = rng.int(0, i)
        out[i], out[j] = out[j], out[i]
    for i in range(len(out)):
        if out[i] == chars[i]:
            k = (i + 1) % len(out)
            out[i], out[k] = out[k], out[i]
    return out


def _encode_map(seed: str, font_id: str) -> dict[str, str]:
    shuffled = _derange(SCRAMBLE_CHARS, DeterministicRng(f"{seed}:sans-ai:{font_id}"))
    return dict(zip(SCRAMBLE_CHARS, shuffled))


def font_bytes(seed: str, font_id: str) -> bytes | None:
    if not FONT_ID_RE.match(font_id):
        return None
    cached = _font_cache.get(font_id)
    if cached is not None:
        _font_cache.move_to_end(font_id)
        return cached

    font = _load_base_font()
    cmap = {32: _glyph_for_char[" "]}
    for plain, scrambled in _encode_map(seed, font_id).items():
        glyph = _glyph_for_char.get(plain)
        if glyph:
            cmap[ord(scrambled)] = glyph
    for table in font["cmap"].tables:
        if table.isUnicode():
            table.cmap = dict(cmap)

    buf = io.BytesIO()
    font.save(buf)
    data = buf.getvalue()
    _font_cache[font_id] = data
    if len(_font_cache) > MAX_CACHED_FONTS:
        _font_cache.popitem(last=False)
    return data


@dataclass
class PageFont:
    id: str
    family: str
    url: str
    mapping: dict[str, str]

    def encode(self, text: str) -> str:
        return "".join(self.mapping.get(ch, ch) for ch in str(text))

    def __call__(self, text: str) -> str:
        return html.escape(self.encode(text), quote=True)

    @property
    def css(self) -> str:
        return (
            f"@font-face {{ font-family: '{self.family}'; src: url('{self.url}') format('truetype'); "
            f"font-display: block; }}"
        )


def page_font(seed: str, page_key: str, prefix: str) -> PageFont:
    digest = hashlib.sha256(f"{seed}:font-id:{page_key}".encode()).digest()
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
    font_id = "".join(alphabet[b % len(alphabet)] for b in digest[:12])
    return PageFont(
        id=font_id,
        family=f"PartnerSans_{font_id}",
        url=f"{prefix}/_assets/fonts/{font_id}.ttf",
        mapping=_encode_map(seed, font_id),
    )
