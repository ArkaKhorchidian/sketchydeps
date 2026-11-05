"""Everything that needs the network: popularity lists, OSV malware reports and publish dates from deps.dev."""
from __future__ import annotations

import gzip
import io
import json
import os
import re
import sys
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

UA = {"User-Agent": "sketchydeps (+https://github.com/ArkaKhorchidian/sketchydeps)", "Accept-Encoding": "gzip"}
TOP_PYPI = "https://raw.githubusercontent.com/hugovk/top-pypi-packages/main/top-pypi-packages.min.json"
TOP_NPM = "https://registry.npmjs.org/npm-high-impact/latest"
OSV = "https://api.osv.dev/v1"
DEPSDEV = "https://api.deps.dev/v3/systems"
# GitHub's malware advisories read "Malicious code in crossenv (npm)" / "Embedded malicious code in ua-parser-js".
# Ordinary vulnerabilities also say "malicious input", so only the summary's own framing counts.
MALWARE = re.compile(r"^(embedded )?malicious (code|package|version)|\bmalware\b|\bbackdoor(ed)?\b|"
                     r"compromised (version|package|release)", re.I)


def cache_dir() -> Path:
    if sys.platform == "win32":
        base = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
    else:
        base = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache"))
    return base / "sketchydeps"


def http(url: str, data: dict | None = None, timeout: float = 30) -> bytes:
    body = json.dumps(data).encode() if data is not None else None
    headers = dict(UA, **({"Content-Type": "application/json"} if body else {}))
    req = urllib.request.Request(url, data=body, headers=headers, method="POST" if body else "GET")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        raw = r.read()
    return gzip.decompress(raw) if raw[:2] == b"\x1f\x8b" else raw


def _cached(name: str, max_age: float, fetch, directory: Path | None = None):
    d = directory or cache_dir()
    p = d / name
    if p.exists() and time.time() - p.stat().st_mtime < max_age:
        try:
            return json.loads(p.read_text())
        except ValueError:
            pass
    try:
        value = fetch()
    except (OSError, ValueError, tarfile.TarError):
        if p.exists():  # stale beats nothing
            return json.loads(p.read_text())
        raise
    try:
        d.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(value))
    except OSError:
        pass
    return value


# ---------------------------------------------------------------------------
# Popular packages
# ---------------------------------------------------------------------------
def top_pypi(directory: Path | None = None) -> list[str]:
    def fetch():
        rows = json.loads(http(TOP_PYPI))["rows"]
        return [re.sub(r"[-_.]+", "-", r["project"]).lower() for r in rows]
    return _cached("top-pypi.json", 30 * 86400, fetch, directory)


def top_npm(directory: Path | None = None) -> list[str]:
    def fetch():
        tarball = json.loads(http(TOP_NPM))["dist"]["tarball"]
        with tarfile.open(fileobj=io.BytesIO(http(tarball)), mode="r:*") as tf:  # http() may have already gunzipped it
            js = tf.extractfile("package/lib/top-download.js").read().decode()
        return re.findall(r"'([^']+)'", js)
    return _cached("top-npm.json", 30 * 86400, fetch, directory)


# ---------------------------------------------------------------------------
# OSV: known malicious packages
# ---------------------------------------------------------------------------
ECO = {"npm": "npm", "pypi": "PyPI"}


@dataclass
class Advisory:
    id: str
    summary: str
    malware: bool


def osv_lookup(pkgs: list[tuple[str, str, str]], directory: Path | None = None) -> dict[tuple[str, str], list[Advisory]]:
    """{(ecosystem, name): advisories} for the exact installed versions."""
    out: dict[tuple[str, str], list[Advisory]] = {}
    ids: dict[tuple[str, str], list[str]] = {}
    for i in range(0, len(pkgs), 500):
        chunk = pkgs[i:i + 500]
        q = {"queries": [{"package": {"name": n, "ecosystem": ECO[e]}, "version": v} for e, n, v in chunk]}
        res = json.loads(http(f"{OSV}/querybatch", q, timeout=60)).get("results", [])
        for (e, n, _), r in zip(chunk, res):
            found = [v["id"] for v in r.get("vulns") or []]
            if found:
                ids[(e, n)] = found
    all_ids = sorted({x for v in ids.values() for x in v})
    details = dict(ThreadPoolExecutor(max_workers=16).map(lambda x: (x, _vuln(x, directory)), all_ids)) if all_ids else {}
    for k, vids in ids.items():
        out[k] = [details[x] for x in vids if x in details]
    return out


def _vuln(vid: str, directory: Path | None) -> Advisory:
    def fetch():
        v = json.loads(http(f"{OSV}/vulns/{urllib.parse.quote(vid)}"))
        return {"summary": v.get("summary") or (v.get("details") or "")[:200], "details": (v.get("details") or "")[:500]}
    try:
        v = _cached(f"osv/{vid}.json", 7 * 86400, fetch, directory)
    except (OSError, ValueError):
        v = {"summary": "", "details": ""}
    malware = vid.startswith("MAL-") or bool(MALWARE.search(v["summary"].strip()))
    return Advisory(vid, v["summary"].strip(), malware)


# ---------------------------------------------------------------------------
# deps.dev: when was this published?
# ---------------------------------------------------------------------------
@dataclass
class Published:
    found: bool
    version_at: float | None = None  # when the installed version was published
    first_at: float | None = None  # when the package first appeared
    error: str | None = None


def _ts(s: str | None) -> float | None:
    if not s:
        return None
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def published(eco: str, name: str, version: str) -> Published:
    system = {"npm": "npm", "pypi": "pypi"}[eco]
    try:
        doc = json.loads(http(f"{DEPSDEV}/{system}/packages/{urllib.parse.quote(name, safe='')}"))
    except urllib.error.HTTPError as e:
        return Published(False) if e.code == 404 else Published(True, error=f"HTTP {e.code}")
    except (OSError, ValueError) as e:
        return Published(True, error=type(e).__name__)
    times = {v["versionKey"]["version"]: _ts(v.get("publishedAt")) for v in doc.get("versions", [])}
    known = [t for t in times.values() if t]
    return Published(True, times.get(version), min(known) if known else None)


def published_all(pkgs: list[tuple[str, str, str]], workers: int = 16, progress=None) -> dict[tuple[str, str], Published]:
    out = {}
    with ThreadPoolExecutor(max_workers=workers) as ex:
        for i, (k, p) in enumerate(ex.map(lambda x: ((x[0], x[1]), published(*x)), pkgs), 1):
            out[k] = p
            if progress:
                progress(i)
    return out
