"""Look inside published npm and PyPI packages, for malware that no database lists yet.

Archives are read in memory. Nothing is unpacked to disk, installed or run.
"""
from __future__ import annotations

import io
import json
import tarfile
import zipfile
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote, urlparse

from .intel import LookupFailed, fetch
from .model import Dep, Finding
from .rules import is_code, scan_code

MAX_ARCHIVE, MAX_FILE, MAX_TOTAL, MAX_FILES = 60_000_000, 5_000_000, 200_000_000, 20_000


def _members(name: str, raw: bytes):
    total = count = 0
    if name.endswith((".whl", ".zip")):
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            for info in z.infolist():
                count += 1
                if info.is_dir() or not is_code(info.filename):
                    continue
                with z.open(info) as f:
                    data = f.read(MAX_FILE + 1)
                total += len(data)
                if total > MAX_TOTAL or count > MAX_FILES:
                    raise ValueError("archive is too large to inspect")
                yield info.filename, data
    else:
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r|*") as t:
            for info in t:
                count += 1
                total += info.size
                if total > MAX_TOTAL or count > MAX_FILES:
                    raise ValueError("archive is too large to inspect")
                if info.isfile() and is_code(info.name):
                    yield info.name, t.extractfile(info).read(MAX_FILE + 1)


def _urls(dep: Dep) -> list[str]:
    if dep.ecosystem == "npm":
        meta = json.loads(fetch(f"https://registry.npmjs.org/{quote(dep.name, safe='@')}/{quote(dep.version)}"))
        urls, host = [meta["dist"]["tarball"]], "registry.npmjs.org"
    else:
        meta = json.loads(fetch(f"https://pypi.org/pypi/{quote(dep.name)}/{quote(dep.version)}/json"))
        # The source archive and one wheel: malware is sometimes added to only one of them.
        by_type = {u["packagetype"]: u["url"] for u in meta["urls"]}
        urls, host = list(by_type.values()), "files.pythonhosted.org"
    if not urls:
        raise ValueError("no files published")
    if any(urlparse(u).hostname != host or urlparse(u).scheme != "https" for u in urls):
        raise ValueError("unexpected download host")
    return urls


def inspect(dep: Dep) -> list[Finding]:
    label = f"{dep.name}@{dep.version}"
    found: dict = {}
    try:
        for url in _urls(dep):
            for member, data in _members(url, fetch(url, limit=MAX_ARCHIVE)):
                inner = member.split("/", 1)[-1] if dep.ecosystem == "npm" or url.endswith(".gz") else member
                for f in scan_code(inner, data.decode("utf-8", "replace"), package=True):
                    # Hooks deeper in the package are never run by npm.
                    if f.rule == "install-script" and "/" in inner:
                        continue
                    found.setdefault(f.rule, (f, inner))
    except (LookupFailed, ValueError, KeyError, OSError, EOFError, tarfile.TarError, zipfile.BadZipFile,
            NotImplementedError, RuntimeError) as e:
        return [Finding("coverage", "package-not-inspected", "medium", f"Could not look inside {label}: {e}"[:300], dep.file,
                        package=dep.name, version=dep.version, fix="Review this package by hand before relying on it.")]
    out = []
    for f, inner in found.values():
        f.evidence = f"{inner}:{f.line}  {f.evidence}"[:260]
        f.title = f"Inside {label}: {f.title[0].lower() + f.title[1:]}"
        f.file, f.line, f.package, f.version, f.dev = dep.file, 0, dep.name, dep.version, dep.dev
        out.append(f)
    return out


def inspect_all(deps) -> list[Finding]:
    todo = {(d.ecosystem, d.name, d.version): d for d in deps if d.ecosystem in ("npm", "PyPI") and d.version}
    with ThreadPoolExecutor(6) as pool:
        return [f for fs in pool.map(inspect, todo.values()) for f in fs]
