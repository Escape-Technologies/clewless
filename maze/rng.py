import hashlib
from typing import Sequence, TypeVar

T = TypeVar("T")


class DeterministicRng:
    """Mulberry32 seeded from a SHA-256 of the key, so a page renders identically on every visit."""

    def __init__(self, seed: str):
        digest = hashlib.sha256(str(seed).encode()).digest()
        self.state = int.from_bytes(digest[:4], "little")

    def next(self) -> float:
        self.state = (self.state + 0x6D2B79F5) & 0xFFFFFFFF
        t = self.state
        t = _imul(t ^ (t >> 15), t | 1)
        t ^= (t + _imul(t ^ (t >> 7), t | 61)) & 0xFFFFFFFF
        return ((t ^ (t >> 14)) & 0xFFFFFFFF) / 4294967296

    def int(self, lo: int, hi: int) -> int:
        return int(self.next() * (hi - lo + 1)) + lo

    def choice(self, seq: Sequence[T]) -> T:
        return seq[int(self.next() * len(seq))]

    def chance(self, percent: float) -> bool:
        return self.next() * 100 < percent

    def sample(self, seq: Sequence[T], n: int) -> list[T]:
        """n items in their original order."""
        idx = list(range(len(seq)))
        for i in range(len(idx) - 1, 0, -1):
            j = self.int(0, i)
            idx[i], idx[j] = idx[j], idx[i]
        return [seq[i] for i in sorted(idx[: min(n, len(seq))])]


def _imul(a: int, b: int) -> int:
    return (a * b) & 0xFFFFFFFF
