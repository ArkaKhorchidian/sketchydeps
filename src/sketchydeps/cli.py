"""sketchydeps: is anything sketchy installed? Typosquats, known malware, fresh releases and install-time code."""
from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from rich.console import Console, Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from . import __version__, inventory, online
from .checks import CRITICAL, HIGH, INFO, MEDIUM, Report, check
from .lookalike import Popular

STYLE = {CRITICAL: "bold white on red", HIGH: "bold red", MEDIUM: "yellow", INFO: "dim"}
LABEL = {CRITICAL: " MALWARE ", HIGH: "high", MEDIUM: "medium", INFO: "info"}


def short(p: Path, cwd: Path) -> str:
    """./node_modules rather than a long absolute path; ~ for the home folder."""
    try:
        return "./" + p.resolve().relative_to(cwd).as_posix()
    except ValueError:
        pass
    try:
        return "~/" + p.resolve().relative_to(Path.home().resolve()).as_posix()
    except ValueError:
        return str(p)


def render(rep: Report, console: Console, show_info: bool = False) -> None:
    serious = rep.serious
    crit = [f for f in serious if f.severity == CRITICAL]
    if crit:
        head = Text.assemble(("Known malware is installed. ", "bold red"),
                             f"{len(serious)} sketchy thing{'s' * (len(serious) != 1)} in {rep.total} packages.")
        border = "red"
    elif serious:
        head = Text.assemble((f"{len(serious)} thing{'s' * (len(serious) != 1)} worth a look", "bold yellow"),
                             f" in {rep.total} installed packages.")
        border = "yellow"
    else:
        head = Text.assemble(("Nothing sketchy", "bold green"), f" in {rep.total} installed packages.")
        border = "green"
    parts: list = [head]
    counts = []
    if rep.pypi:
        counts.append(f"{rep.pypi} Python")
    if rep.npm:
        counts.append(f"{rep.npm} npm")
    sub = " + ".join(counts) + (f"  ·  {'; '.join(rep.where)}" if rep.where else "")
    parts += [Text(sub, "dim"), Text("")]

    rows = [f for f in rep.findings if show_info or f.severity != INFO]
    if rows:
        t = Table(box=None, show_header=False, padding=(0, 2), expand=True)
        t.add_column("", no_wrap=True)
        t.add_column("Package", no_wrap=True)
        t.add_column("Details", ratio=1)
        for f in rows:
            name = f.pkg + (f"@{f.version}" if f.version else "")
            t.add_row(Text(LABEL[f.severity], STYLE[f.severity]), Text(name, "bold"),
                      Text.assemble((f.title, "bold" if f.severity != INFO else ""), ("  " + f.detail, "dim")))
        parts += [t, Text("")]

    checks = Table.grid(padding=(0, 1))
    checks.add_column(width=2)
    checks.add_column()

    def line(ok: bool | None, text: str):
        mark = Text("✓", "green") if ok else Text("•", "dim") if ok is None else Text("✗", "red")
        checks.add_row(mark, text)


    line(not crit, "Known malware (OSV / GitHub advisories)" + ("" if not crit else f": {len(crit)} found"))
    looks = [f for f in serious if f.title.startswith("Looks like")]
    line(not looks, "Typosquats of popular packages" + (f": {len(looks)} lookalike{'s' * (len(looks) != 1)}" if looks else ""))
    fresh = [f for f in serious if f.title == "Brand-new package"]
    line(not fresh, "Packages that appeared in the last month" + (f": {len(fresh)}" if fresh else ""))
    if rep.npm:
        scripts = [f for f in serious if f.title.startswith("Suspicious")]
        line(not scripts, "Install scripts that download or decode things" + (f": {len(scripts)}" if scripts else ""))
    if rep.pypi:
        pth = [f for f in serious if f.title.startswith("Runs code")]
        line(not pth, "Python .pth files that run code at start-up" + (f": {len(pth)}" if pth else ""))
    if rep.fresh:
        names = ", ".join(f"{p.name} {p.version}" for p, _ in sorted(rep.fresh, key=lambda x: -x[1])[:3])
        more = f" and {len(rep.fresh) - 3} more" if len(rep.fresh) > 3 else ""
        line(None, f"{len(rep.fresh)} on releases from the last week ({names}{more}). Usually fine; it's also where "
                   "hijacked releases show up first")
    if rep.install_hooks:
        line(None, f"{len(rep.install_hooks)} npm packages run ordinary install scripts (node-gyp and friends)")
    if rep.vulnerable:
        line(None, f"{len(rep.vulnerable)} packages have known (non-malware) vulnerabilities: run npm audit or pip-audit")
    parts.append(checks)
    if rep.notes:
        parts += [Text("")] + [Text(n, "yellow") for n in rep.notes]
    console.print(Panel(Group(*parts), title="[bold]sketchydeps[/]", border_style=border, padding=(1, 2)))
    console.print(Text("  Share: ", "dim") + Text(rep.share(), "italic"))
    console.print()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="sketchydeps", description="Check what's installed for typosquats, known malware, "
                                 "brand-new releases and install-time code.")
    ap.add_argument("path", nargs="?", default=".", help="project folder (default: current folder)")
    ap.add_argument("--python", metavar="PATH", help="python executable or virtualenv to check (default: ./.venv, "
                    "the active venv, or python3)")
    ap.add_argument("--no-python", action="store_true", help="skip Python packages")
    ap.add_argument("--no-npm", action="store_true", help="skip node_modules")
    ap.add_argument("--global", dest="global_", action="store_true", help="also check globally installed npm packages")
    ap.add_argument("--days", type=int, default=7, help="flag releases younger than this many days (default 7)")
    ap.add_argument("--all", action="store_true", help="also list informational findings")
    ap.add_argument("--json", action="store_true", help="print findings as JSON")
    ap.add_argument("--offline", action="store_true", help="only run the checks that need no network")
    ap.add_argument("-V", "--version", action="version", version=f"sketchydeps {__version__}")
    a = ap.parse_args(argv)
    console = Console(stderr=a.json)
    cwd = Path(a.path).resolve()

    pkgs, pths, where = [], [], []
    if not a.no_python:
        sites, label = inventory.python_site_dirs(cwd, a.python)
        if sites:
            pkgs += inventory.python_packages(sites)
            pths += inventory.pth_files(sites)
            where.append(f"Python: {short(Path(label), cwd)}")
    if not a.no_npm:
        roots = inventory.node_modules_dirs(cwd, a.global_)
        if roots:
            pkgs += inventory.npm_packages(roots)
            where.append("npm: " + ", ".join(short(r, cwd) for r in roots))
    if not pkgs:
        console.print("[yellow]Found no installed packages.[/] Run it in a project with node_modules or a .venv, "
                      "or point --python at an environment.")
        return 2

    notes = []
    popular: dict[str, Popular | None] = {"pypi": None, "npm": None}
    advisories = published = None
    if not a.offline:
        keys = [(p.ecosystem, p.name, p.version) for p in pkgs]
        with console.status(f"Checking {len(pkgs)} packages against OSV, deps.dev and the popularity lists…"):
            for eco, fn in (("pypi", online.top_pypi), ("npm", online.top_npm)):
                if any(p.ecosystem == eco for p in pkgs):
                    try:
                        popular[eco] = Popular(fn())
                    except (OSError, ValueError) as e:
                        notes.append(f"Couldn't load the popular {eco} list ({type(e).__name__}); skipped typosquat check.")
            try:
                advisories = online.osv_lookup(keys)
            except (OSError, ValueError) as e:
                notes.append(f"Couldn't reach OSV ({type(e).__name__}); skipped the malware check.")
            published = online.published_all(keys)
            errors = sum(1 for p in published.values() if p.error)
            if errors:
                notes.append(f"{errors} publish-date lookups failed.")
    else:
        notes.append("Offline: only checked .pth files and install scripts.")

    rep = check(pkgs, pths, popular, advisories, published, new_version_days=a.days)
    rep.where, rep.notes = where, notes
    if a.json:
        print(json.dumps({"total": rep.total, "python": rep.pypi, "npm": rep.npm,
                          "findings": [asdict(f) for f in rep.findings], "vulnerable": rep.vulnerable,
                          "install_hooks": [f"{p.name}@{p.version}" for p in rep.install_hooks], "notes": notes},
                         indent=2))
    else:
        render(rep, console, a.all)
    worst = min((f.severity for f in rep.findings), key=lambda s: {CRITICAL: 0, HIGH: 1, MEDIUM: 2, INFO: 3}[s],
                default=INFO)
    return 1 if worst in (CRITICAL, HIGH) else 0


if __name__ == "__main__":
    sys.exit(main())
