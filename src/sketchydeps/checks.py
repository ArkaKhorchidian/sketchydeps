"""Turn an inventory plus online lookups into findings."""
from __future__ import annotations

import re
import time
from dataclasses import dataclass, field

from .inventory import Pkg, PthFile
from .lookalike import Popular
from .online import Advisory, Published

CRITICAL, HIGH, MEDIUM, INFO = "critical", "high", "medium", "info"
ORDER = {CRITICAL: 0, HIGH: 1, MEDIUM: 2, INFO: 3}
DAY = 86400

# install hooks that thousands of legitimate packages use
BENIGN_HOOK = re.compile(r"^\s*(node-gyp(-build)? rebuild|node-gyp-build|prebuild-install( \|\| node-gyp rebuild)?.*|"
                         r"node-pre-gyp install.*|node install(\.js)?|node \./?install\.js|node scripts/postinstall\.js|"
                         r"husky install|husky|patch-package|opencollective(-postinstall)?.*|node-gyp-build-optional-packages|"
                         r"node ./postinstall\.js|node postinstall\.js|is-ci \|\| husky install|tsc|npm run build)\s*$", re.I)
SUSPICIOUS_HOOK = re.compile(r"curl |wget |https?://|base64|\beval\b|child_process|powershell|Invoke-|\bnc \b|"
                             r"/dev/tcp|\.sh\b|bash -c|sh -c|\bexec\(|Buffer\.from\(", re.I)


@dataclass
class Finding:
    severity: str
    pkg: str
    version: str
    ecosystem: str
    title: str
    detail: str = ""
    path: str = ""


@dataclass
class Report:
    pypi: int = 0
    npm: int = 0
    findings: list[Finding] = field(default_factory=list)
    vulnerable: list[str] = field(default_factory=list)  # ordinary (non-malware) known vulnerabilities
    install_hooks: list[Pkg] = field(default_factory=list)  # packages that run code on install (benign-looking)
    fresh: list[tuple[Pkg, float]] = field(default_factory=list)  # on a release from the last few days
    where: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def total(self) -> int:
        return self.pypi + self.npm

    @property
    def serious(self) -> list[Finding]:
        return [f for f in self.findings if f.severity in (CRITICAL, HIGH, MEDIUM)]

    def share(self) -> str:
        n = len(self.serious)
        what = f"{n} sketchy" if n else "nothing sketchy"
        return (f"I checked {self.total} installed packages for typosquats, malware and fresh-from-the-oven releases: "
                f"{what}. Check yours: uvx sketchydeps")


def ago(ts: float, now: float) -> str:
    d = (now - ts) / DAY
    return "today" if d < 1 else f"{d:.0f} day{'s' * (round(d) != 1)} ago"


def check(pkgs: list[Pkg], pths: list[PthFile], popular: dict[str, Popular | None],
          advisories: dict[tuple[str, str], list[Advisory]] | None,
          published: dict[tuple[str, str], Published] | None, now: float | None = None,
          new_version_days: int = 7, new_package_days: int = 30) -> Report:
    now = now or time.time()
    rep = Report(pypi=sum(p.ecosystem == "pypi" for p in pkgs), npm=sum(p.ecosystem == "npm" for p in pkgs))
    f = rep.findings
    for p in pkgs:
        key = (p.ecosystem, p.name)
        # 1. reported as malware
        for adv in (advisories or {}).get(key, []):
            if adv.malware:
                f.append(Finding(CRITICAL, p.name, p.version, p.ecosystem, "Known malware",
                                 f"{adv.id}: {adv.summary}", p.path))
                break
        else:
            if (advisories or {}).get(key):
                rep.vulnerable.append(f"{p.name}@{p.version}")
        # 2. one keystroke from a popular package
        pop = popular.get(p.ecosystem)
        if pop:
            target = pop.lookalike(p.name)
            if target:
                f.append(Finding(HIGH, p.name, p.version, p.ecosystem, f"Looks like {target}",
                                 f"one keystroke away from the popular '{target}'. Did you mean to install it?", p.path))
        # 3. install-time code
        hooks = {k: v for k, v in p.scripts.items() if not BENIGN_HOOK.match(v)}
        if hooks:
            bad = {k: v for k, v in hooks.items() if SUSPICIOUS_HOOK.search(v)}
            if bad:
                k, v = next(iter(bad.items()))
                f.append(Finding(HIGH, p.name, p.version, p.ecosystem, f"Suspicious {k} script",
                                 f"runs `{v[:120]}` when installed", p.path))
            else:
                rep.install_hooks.append(p)
        elif p.scripts:
            rep.install_hooks.append(p)
        # 4. brand new
        pub = (published or {}).get(key) if not (p.source or "").startswith("file:") else None  # your own local code
        if pub and pub.found:
            if pub.first_at and now - pub.first_at < new_package_days * DAY:
                f.append(Finding(MEDIUM, p.name, p.version, p.ecosystem, "Brand-new package",
                                 f"first published {ago(pub.first_at, now)}", p.path))
            elif pub.version_at and now - pub.version_at < new_version_days * DAY:
                rep.fresh.append((p, pub.version_at))  # normal for busy projects; listed, not alarmed
        elif pub and not pub.found and not p.source:
            f.append(Finding(INFO, p.name, p.version, p.ecosystem, "Not on the public registry",
                             "private, local, or removed from the registry (removals are often malware takedowns)",
                             p.path))
        if p.source:
            f.append(Finding(INFO, p.name, p.version, p.ecosystem, "Installed from outside the registry",
                             p.source[:120], p.path))
    for pth in pths:
        f.append(Finding(HIGH, pth.path.replace("\\", "/").rsplit("/", 1)[-1], "", "pypi",
                         "Runs code every time Python starts",
                         "a .pth file with: " + "; ".join(c[:100] for c in pth.code[:2]), pth.path))
    f.sort(key=lambda x: (ORDER[x.severity], x.ecosystem, x.pkg))
    return rep
