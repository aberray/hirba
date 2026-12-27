"""Scan one directory tree."""
from __future__ import annotations

import os
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from .deps import missing_lock, parser_for
from .model import Config, Dep, Finding, finalize
from .rules import clean, is_code, scan_code, scan_workflow

MAX_FILE = 5_000_000
MAX_LOCK = 60_000_000
REGISTRIES = {"registry.npmjs.org", "registry.yarnpkg.com", "pypi.org", "files.pythonhosted.org", "rubygems.org",
              "github.com/rust-lang/crates.io-index", "index.crates.io"}


@dataclass
class Result:
    name: str
    findings: list = field(default_factory=list)
    suppressed: list = field(default_factory=list)
    deps: list = field(default_factory=list)
    files: int = 0
    warnings: list = field(default_factory=list)
    error: str = ""


def list_files(root: Path) -> list[str]:
    """Tracked and new files in a git checkout. Ignored build output is skipped, committed node_modules is not."""
    if (root / ".git").exists():
        r = subprocess.run(["git", "-C", str(root), "-c", "core.fsmonitor=false", "ls-files", "-z", "-co", "--exclude-standard"],
                           capture_output=True)
        if r.returncode == 0:
            return sorted(set(filter(None, r.stdout.decode("utf-8", "surrogateescape").split("\0"))))
    out = []
    for base, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d != ".git"]
        out += [(Path(base) / f).relative_to(root).as_posix() for f in files]
    return sorted(out)


def _source_finding(d: Dep, cfg: Config) -> Finding | None:
    """A dependency fetched from somewhere other than its normal registry."""
    src = re.sub(r"^(git|registry|sparse|direct|url)\+", "", d.source)
    if not src or src.startswith(("file:", "link:", "workspace:", ".")):
        return None
    u = urlparse(src)
    where = f"{u.hostname or ''}{u.path}".removesuffix(".git").rstrip("/")
    trusted = REGISTRIES | set(cfg.trusted_registries)
    if u.scheme == "https" and (u.hostname in trusted or where in trusted):
        return None
    plain = u.scheme in ("http", "git")
    return Finding("code", "unusual-source", "high" if plain else "medium",
                   f"{d.name} is downloaded " + ("without encryption" if plain else "from outside the normal registry"),
                   d.file, evidence=clean(d.source), package=d.name, version=d.version, dev=d.dev,
                   fix="Use the official registry, or add the host to trusted_registries if it is yours.")


def scan_tree(root: Path, name: str, cfg: Config) -> Result:
    """Everything that can be found offline."""
    res = Result(name)
    files = list_files(root)
    present = set(files)
    for rel in files:
        path = root / rel
        if any(rel == p or rel.startswith(p.rstrip("/") + "/") for p in cfg.exclude_paths):
            continue
        if path.is_symlink() or not path.is_file():     # never follow links out of the repository
            continue
        shown = rel.encode("utf-8", "replace").decode()
        parse = parser_for(rel)
        size = path.stat().st_size
        with path.open("rb") as fh:
            head = fh.read(64).decode("utf-8", "replace")
        code = is_code(rel, head)
        if not parse and not code:
            continue
        if size > (MAX_LOCK if parse else MAX_FILE):
            res.findings.append(Finding("coverage", "file-too-large", "low", "File is too large to check", shown,
                                        fix="Check by hand that it belongs in the repository."))
            continue
        raw = path.read_bytes()
        text = raw.decode("utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8", "replace").replace("\r\n", "\n")
        res.files += 1
        if parse:
            try:
                found = parse(text.lstrip("\ufeff"), shown)
            except Exception as e:                      # a broken lockfile must not pass quietly
                res.findings.append(Finding("coverage", "unreadable-lockfile", "high",
                                            f"Dependencies could not be read ({type(e).__name__})", shown,
                                            fix="Regenerate this file. Its packages were not checked."))
                found = []
            merged: dict = {}
            for d in found:
                key = (d.ecosystem, d.name, d.version)
                if key not in merged or merged[key].dev:
                    merged[key] = d
            res.deps += merged.values()
            res.findings += filter(None, (_source_finding(d, cfg) for d in merged.values()))
            loose = [d.name for d in merged.values() if not d.version and not d.source]
            if loose:
                res.findings.append(Finding("coverage", "unpinned-dependency", "low",
                                            f"{len(loose)} dependencies have no exact version, so they were not checked", shown,
                                            evidence=", ".join(loose[:8]), fix="Pin exact versions or commit a lockfile."))
        if missing_lock(rel, text, present):
            res.findings.append(Finding("coverage", "no-lockfile", "low", "No lockfile, so its dependencies were not checked",
                                        shown, fix="Commit the lockfile."))
        if code and not parse:
            res.findings += scan_code(shown, text)
        if re.search(r"(^|/)\.github/workflows/[^/]+\.ya?ml$|(^|/)action\.ya?ml$", rel):
            res.findings += scan_workflow(shown, text, cfg.trusted_action_owners)
    return res


def complete(res: Result, cfg: Config, intel=None, inspect_deps=()) -> Result:
    """Add online results, then rank and apply the ignore list."""
    if intel:
        res.findings += intel.check([d for d in res.deps if not cfg.is_internal(d.name)])
        res.warnings = list(intel.warnings)
    if inspect_deps:
        from .packages import inspect_all
        res.findings += inspect_all([d for d in inspect_deps if not cfg.is_internal(d.name)])
    ranked = finalize(res.findings)
    res.suppressed = [f for f in ranked if cfg.ignored(f)]
    res.findings = [f for f in ranked if not cfg.ignored(f)]
    return res


def new_findings(head: Result, base: Result) -> list[Finding]:
    known = {f.fingerprint for f in base.findings + base.suppressed}
    return [f for f in head.findings if f.fingerprint not in known]


def new_deps(head: Result, base: Result) -> list[Dep]:
    known = {(d.ecosystem, d.name, d.version) for d in base.deps}
    return [d for d in head.deps if (d.ecosystem, d.name, d.version) not in known]
