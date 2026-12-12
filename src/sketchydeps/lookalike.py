"""Spot names that are one keystroke away from a popular package: the classic typosquat."""
from __future__ import annotations

import re

CONFUSABLE = [("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("i", "l"), ("5", "s"), ("3", "e")]


def one_edit(a: str, b: str) -> bool:
    """True if a and b differ by exactly one substitution, insertion, deletion or swap of neighbours."""
    if a == b:
        return False
    la, lb = len(a), len(b)
    if abs(la - lb) > 1:
        return False
    if la == lb:
        diff = [i for i in range(la) if a[i] != b[i]]
        if len(diff) == 1:
            return True
        return len(diff) == 2 and diff[1] == diff[0] + 1 and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]]
    if la > lb:
        a, b = b, a  # a is the shorter one
    i = 0
    while i < len(a) and a[i] == b[i]:
        i += 1
    return a[i:] == b[i + 1:]


def skeleton(name: str) -> str:
    """Collapse separators and look-alike characters: 'reqeusts' stays, 'djang0' -> 'django', 'py-yaml' -> 'pyyaml'."""
    s = re.sub(r"[-_.@/]+", "", name.lower())
    for a, b in CONFUSABLE:
        s = s.replace(a, b)
    return s


class Popular:
    """The most-downloaded package names for one ecosystem, ranked."""

    def __init__(self, names: list[str], targets: int = 5000):
        self.rank = {n: i for i, n in enumerate(names)}
        self.targets = [n for n in names[:targets] if len(n.split("/")[-1]) >= 5]
        self.by_len: dict[int, list[str]] = {}
        for n in self.targets:
            self.by_len.setdefault(len(n), []).append(n)
        self.by_skel: dict[str, str] = {}
        for n in self.targets:
            self.by_skel.setdefault(skeleton(n), n)

    def __contains__(self, name: str) -> bool:
        return name in self.rank

    def __len__(self) -> int:
        return len(self.rank)

    def lookalike(self, name: str) -> str | None:
        """The popular package `name` is imitating, if any. Popular names themselves never match."""
        if name in self.rank or len(name) < 5:
            return None
        for L in (len(name) - 1, len(name), len(name) + 1):
            for p in self.by_len.get(L, ()):
                if one_edit(name, p) and not _legit_pair(name, p):
                    return p
        hit = self.by_skel.get(skeleton(name))
        if hit and hit != name and not _legit_pair(name, hit):
            return hit
        return None


# real, unrelated packages that happen to be one edit from a popular name
KNOWN_PAIRS = {frozenset(p) for p in [
    ("babel", "label"), ("react-dom", "react-don"), ("jsonc", "json5"), ("colors", "color"),
]}


def _legit_pair(a: str, b: str) -> bool:
    if frozenset((a, b)) in KNOWN_PAIRS:
        return True
    if a.startswith("@") and "/" in a and a.split("/", 1)[0] == b.split("/", 1)[0]:
        return True  # same npm scope: only the scope's owner can publish there, so it can't be a squat
    return a + "s" == b or b + "s" == a  # plurals are usually separate, real projects
