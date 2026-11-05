"""Find what's actually installed: a Python environment's site-packages and a project's node_modules."""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass, field
from email.parser import HeaderParser
from pathlib import Path

INSTALL_HOOKS = ("preinstall", "install", "postinstall")


@dataclass
class Pkg:
    name: str
    version: str
    ecosystem: str  # "npm" or "pypi"
    path: str
    scripts: dict[str, str] = field(default_factory=dict)  # npm install hooks only
    source: str | None = None  # non-registry origin (git URL, local path)


@dataclass
class PthFile:
    path: str
    code: list[str]  # lines Python executes at every start-up


def norm_py(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


# ---------------------------------------------------------------------------
# Python
# ---------------------------------------------------------------------------
def _site_dirs(env: Path) -> list[Path]:
    out = sorted(env.glob("lib/python*/site-packages")) + sorted(env.glob("lib64/python*/site-packages"))
    if (env / "Lib" / "site-packages").is_dir():
        out.append(env / "Lib" / "site-packages")
    return [p for p in out if p.is_dir()]


def python_site_dirs(cwd: Path, python: str | None = None) -> tuple[list[Path], str]:
    """Where the user's packages live: a venv in this folder, the active venv, or the default python3."""
    if python:
        p = Path(python)
        if p.is_dir():
            return (_site_dirs(p) or [p]), str(p)
        return _ask_python(python)
    for name in (".venv", "venv", "env", ".env"):
        env = cwd / name
        if (env / "pyvenv.cfg").exists() and _site_dirs(env):
            return _site_dirs(env), str(env)
    venv = os.environ.get("VIRTUAL_ENV")
    if venv and _site_dirs(Path(venv)):
        return _site_dirs(Path(venv)), venv
    for exe in ("python3", "python"):
        dirs, label = _ask_python(exe)
        if dirs:
            return dirs, label
    return [], ""


def _ask_python(exe: str) -> tuple[list[Path], str]:
    code = ("import json, site, sys; d = list(getattr(site, 'getsitepackages', lambda: [])()); "
            "u = site.getusersitepackages() if site.ENABLE_USER_SITE else None; "
            "print(json.dumps([sys.executable, d + ([u] if u else [])]))")
    try:
        out = subprocess.run([exe, "-c", code], capture_output=True, text=True, timeout=15)
        executable, dirs = json.loads(out.stdout)
    except (OSError, ValueError, subprocess.SubprocessError):
        return [], ""
    return [Path(d) for d in dirs if Path(d).is_dir()], executable


def python_packages(site_dirs: list[Path]) -> list[Pkg]:
    out: dict[str, Pkg] = {}
    for site in site_dirs:
        for meta_dir in list(site.glob("*.dist-info")) + list(site.glob("*.egg-info")):
            meta = meta_dir / ("METADATA" if meta_dir.suffix == ".dist-info" else "PKG-INFO")
            if not meta.is_file():
                continue
            try:
                head = HeaderParser().parsestr(meta.read_text(encoding="utf-8", errors="replace").split("\n\n", 1)[0])
            except Exception:
                continue
            name, version = head.get("Name"), head.get("Version")
            if not name or not version:
                continue
            p = Pkg(norm_py(name), version.strip(), "pypi", str(meta_dir))
            du = meta_dir / "direct_url.json"
            if du.is_file():
                try:
                    url = json.loads(du.read_text()).get("url", "")
                    if url and "pypi.org" not in url and "files.pythonhosted.org" not in url:
                        p.source = url
                except ValueError:
                    pass
            out.setdefault(p.name, p)
    return sorted(out.values(), key=lambda p: p.name)


# .pth files run any line that starts with "import" every time Python starts
BENIGN_PTH = re.compile(r"^(zz[-_]?distutils-precedence|distutils-precedence|_virtualenv|__editable__\..*|.*-nspkg|pywin32|"
                        r"a1_coverage|coverage.*|_pytest.*|matplotlib|easy-install|setuptools.*|"
                        r"zope\..*|google.*|sitecustomize|_uv_ephemeral_overlay|homebrew.*|"
                        r"__editable___.*|.*_finder|virtualenv_path_extensions|distutils)\.pth$", re.I)


def pth_files(site_dirs: list[Path]) -> list[PthFile]:
    out = []
    for site in site_dirs:
        for f in sorted(site.glob("*.pth")):
            if BENIGN_PTH.match(f.name):
                continue
            try:
                lines = f.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                continue
            code = [ln.strip() for ln in lines if ln.startswith(("import ", "import\t"))]
            if code and all("SETUPTOOLS_USE_DISTUTILS" in c or "_distutils_hack" in c for c in code):
                continue  # setuptools' own shim, whatever the file is called
            if code:
                out.append(PthFile(str(f), code))
    return out


# ---------------------------------------------------------------------------
# npm
# ---------------------------------------------------------------------------
def node_modules_dirs(cwd: Path, global_: bool = False) -> list[Path]:
    out = []
    if (cwd / "node_modules").is_dir():
        out.append(cwd / "node_modules")
    if global_:
        try:
            npm = "npm.cmd" if sys.platform == "win32" else "npm"
            root = subprocess.run([npm, "root", "-g"], capture_output=True, text=True, timeout=20).stdout.strip()
            if root and Path(root).is_dir():
                out.append(Path(root))
        except (OSError, subprocess.SubprocessError):
            pass
    return out


def _package_dirs(nm: Path):
    for entry in sorted(nm.iterdir()) if nm.is_dir() else []:
        if entry.name.startswith(".") or entry.is_symlink():  # .bin, .cache; symlinks = workspace/local packages
            continue
        if entry.name.startswith("@") and entry.is_dir():
            for sub in sorted(entry.iterdir()):
                if sub.is_dir() and not sub.is_symlink():
                    yield sub
        elif entry.is_dir():
            yield entry


def npm_packages(roots: list[Path], max_depth: int = 12) -> list[Pkg]:
    out: dict[tuple[str, str], Pkg] = {}

    def walk(nm: Path, depth: int):
        if depth > max_depth:
            return
        for d in _package_dirs(nm):
            pj = d / "package.json"
            if pj.is_file():
                try:
                    data = json.loads(pj.read_text(encoding="utf-8", errors="replace"))
                except ValueError:
                    data = None
                if isinstance(data, dict) and data.get("name") and data.get("version"):
                    scripts = data.get("scripts") if isinstance(data.get("scripts"), dict) else {}
                    hooks = {k: str(v) for k, v in scripts.items() if k in INSTALL_HOOKS}
                    if data.get("gypfile") and "install" not in hooks:  # npm runs node-gyp for these
                        hooks["install"] = "node-gyp rebuild"
                    p = Pkg(data["name"], str(data["version"]), "npm", str(d), hooks)
                    out.setdefault((p.name, p.version), p)
            walk(d / "node_modules", depth + 1)

    for root in roots:
        walk(root, 0)
    # pnpm keeps real packages in node_modules/.pnpm/<name>@<version>/node_modules/<name>
    for root in roots:
        store = root / ".pnpm"
        if store.is_dir():
            for entry in store.iterdir():
                walk(entry / "node_modules", 0)
    return sorted(out.values(), key=lambda p: (p.name, p.version))
