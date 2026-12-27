"""Known vulnerabilities and malicious packages (OSV), exploited list (CISA KEV), likelihood (EPSS)."""
from __future__ import annotations

import json
import math
import re
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote

from . import NAME, VERSION
from .model import SEVERITIES, Dep, Finding

OSV = "https://api.osv.dev/v1"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_MIRROR = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
EPSS = "https://api.first.org/data/v1/epss?cve="


class LookupFailed(Exception):
    """Vulnerability data could not be fetched, so the result would be incomplete."""


def fetch(url: str, body=None, headers=None, limit=50_000_000, tries=3) -> bytes:
    data = json.dumps(body).encode() if body is not None else None
    hdr = {"User-Agent": f"{NAME}/{VERSION}", "Accept": "application/json", **(headers or {})}
    if data:
        hdr["Content-Type"] = "application/json"
    for attempt in range(tries):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, data, hdr), timeout=30) as r:
                out = r.read(limit + 1)
                if len(out) > limit:
                    raise LookupFailed(f"response too large: {url}")
                return out
        except urllib.error.HTTPError as e:
            if e.code < 500 and e.code != 429 or attempt == tries - 1:
                raise LookupFailed(f"HTTP {e.code} from {url.split('?')[0]}") from e
        except OSError as e:
            if attempt == tries - 1:
                raise LookupFailed(f"{url.split('?')[0]}: {e}") from e
        time.sleep(2 ** attempt)
    raise LookupFailed(url)


def cvss3(vector: str) -> float | None:
    m = dict(p.split(":", 1) for p in vector.split("/") if ":" in p)
    try:
        changed = m["S"] == "C"
        av = {"N": .85, "A": .62, "L": .55, "P": .2}[m["AV"]]
        ac = {"L": .77, "H": .44}[m["AC"]]
        pr = {"N": .85, "L": .68 if changed else .62, "H": .5 if changed else .27}[m["PR"]]
        ui = {"N": .85, "R": .62}[m["UI"]]
        c, i, a = ({"H": .56, "L": .22, "N": 0}[m[k]] for k in "CIA")
    except KeyError:
        return None
    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    impact = 7.52 * (iss - .029) - 3.25 * (iss - .02) ** 15 if changed else 6.42 * iss
    if impact <= 0:
        return 0.0
    score = min((1.08 if changed else 1) * (impact + 8.22 * av * ac * pr * ui), 10)
    return math.ceil(round(score * 10, 5)) / 10


def severity(vuln: dict) -> str | None:
    label = str((vuln.get("database_specific") or {}).get("severity", "")).lower()
    label = {"moderate": "medium"}.get(label, label)
    if label in SEVERITIES:
        return label
    scores = [cvss3(s.get("score", "")) for s in vuln.get("severity", []) if s.get("type") == "CVSS_V3"]
    scores = [s for s in scores if s is not None]
    if not scores:
        return None
    s = max(scores)
    return "critical" if s >= 9 else "high" if s >= 7 else "medium" if s >= 4 else "low"


def _vkey(v: str):
    release, _, pre = v.lstrip("v").split("+")[0].partition("-")
    return [int(x) for x in re.findall(r"\d+", release)], not pre, pre


def fixed_version(vuln: dict, dep: Dep) -> str:
    """Lowest fixed version above the installed one."""
    fixes = {e["fixed"] for a in vuln.get("affected", [])
             if _norm(dep.ecosystem, a.get("package", {}).get("name", "")) == _norm(dep.ecosystem, dep.name)
             for r in a.get("ranges", []) if r.get("type") != "GIT"
             for e in r.get("events", []) if "fixed" in e}
    higher = sorted((f for f in fixes if _vkey(f) > _vkey(dep.version)), key=_vkey)
    return higher[0] if higher else ""


def _norm(eco: str, name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower() if eco == "PyPI" else name.lower() if eco == "NuGet" else name


class Intel:
    """Caches everything for the length of a run, so an org scan asks each question once."""

    def __init__(self):
        self.ids: dict = {}
        self.vulns: dict = {}
        self.epss: dict = {}
        self._kev = None
        self.warnings: list[str] = []

    def _query(self, deps: list[Dep]):
        todo = {(d.ecosystem, d.name, d.version) for d in deps} - self.ids.keys()
        pending = [(k, None) for k in sorted(todo)]
        found = {k: set() for k in todo}
        while pending:
            batch, pending = pending[:500], pending[500:]
            queries = [{"package": {"ecosystem": e, "name": n}, "version": v,
                        **({"page_token": t} if t else {})} for (e, n, v), t in batch]
            results = json.loads(fetch(f"{OSV}/querybatch", {"queries": queries})).get("results", [])
            if len(results) != len(batch):
                raise LookupFailed("OSV returned an incomplete batch")
            for (key, _), r in zip(batch, results):
                r = r or {}
                found[key].update(v["id"] for v in r.get("vulns") or [])
                if r.get("next_page_token"):
                    pending.append((key, r["next_page_token"]))
        need = sorted(set().union(*found.values()) - self.vulns.keys()) if found else []
        with ThreadPoolExecutor(12) as pool:
            for vid, raw in zip(need, pool.map(lambda i: fetch(f"{OSV}/vulns/{quote(i, safe='')}"), need)):
                self.vulns[vid] = json.loads(raw)
        self.ids.update(found)

    def kev(self) -> set:
        if self._kev is None:
            self._kev = set()
            for url in (KEV, KEV_MIRROR):
                try:
                    self._kev = {v["cveID"] for v in json.loads(fetch(url, tries=2))["vulnerabilities"]}
                    break
                except (LookupFailed, ValueError, KeyError):
                    continue
            else:
                self.warnings.append("CISA's exploited-vulnerability list was unreachable; urgency may be too low.")
        return self._kev

    def _load_epss(self, cves):
        todo = sorted(set(cves) - self.epss.keys())
        for i in range(0, len(todo), 80):
            chunk = todo[i:i + 80]
            try:
                rows = json.loads(fetch(EPSS + ",".join(chunk) + "&limit=100", tries=2))["data"]
                self.epss.update({r["cve"]: float(r["epss"]) for r in rows})
            except (LookupFailed, ValueError, KeyError):
                msg = "EPSS exploit-likelihood scores were unreachable; urgency may be too low."
                if msg not in self.warnings:
                    self.warnings.append(msg)
                return
            for c in chunk:
                self.epss.setdefault(c, None)

    def check(self, deps: list[Dep]) -> list[Finding]:
        deps = [d for d in deps if d.version]
        if not deps:
            return []
        self._query(deps)
        out = []
        for d in dict.fromkeys(deps):
            groups: list[tuple[set, list]] = []         # merge GHSA / PYSEC / GO records of one flaw
            for vid in sorted(self.ids[d.ecosystem, d.name, d.version]):
                v = self.vulns[vid]
                if v.get("withdrawn"):
                    continue
                names, records = {vid, *v.get("aliases", [])}, [v]
                if vid.startswith("MAL-"):              # never folded into an ordinary advisory
                    groups.append((names, records))
                    continue
                rest = []
                for g in groups:
                    if g[0] & names and not any(r["id"].startswith("MAL-") for r in g[1]):
                        names, records = names | g[0], g[1] + records
                    else:
                        rest.append(g)
                groups = rest + [(names, records)]
            out += [self._finding(d, *g) for g in groups]
        cves = {a for f in out for a in f.aliases if a.startswith("CVE-")}
        if cves:
            kev = self.kev()
            self._load_epss(cves)
            for f in out:
                mine = [a for a in f.aliases if a.startswith("CVE-")]
                f.exploited = any(c in kev for c in mine)
                scores = [self.epss[c] for c in mine if self.epss.get(c) is not None]
                f.epss = max(scores) if scores else None
        return out

    def _finding(self, d: Dep, names: set, records: list) -> Finding:
        ids = sorted(names, key=lambda i: (not i.startswith("MAL-"), not i.startswith("CVE-"),
                                           not i.startswith("GHSA-"), i))
        summary = next((r["summary"] for r in records if r.get("summary")), "") or \
            (next((r["details"] for r in records if r.get("details")), "No description").strip().splitlines() or [""])[0]
        summary = summary[:180]
        base = dict(file=d.file, package=d.name, version=d.version, aliases=ids, dev=d.dev, rule=ids[0])
        planted = any("CWE-506" in ((r.get("database_specific") or {}).get("cwe_ids") or []) for r in records)
        if ids[0].startswith("MAL-") or planted:            # CWE-506: embedded malicious code
            return Finding("malicious-package", severity="critical", title=summary, **base,
                           fix="Remove it now. Treat every machine and CI job that installed it as compromised, "
                               "and rotate the credentials they could reach.")
        rated = [s for s in map(severity, records) if s]
        fixes = sorted({f for r in records if (f := fixed_version(r, d))}, key=_vkey)
        return Finding("vulnerability", severity=min(rated, key=SEVERITIES.index) if rated else "medium",
                       title=summary + ("" if rated else " (no severity published; assumed medium)"), **base,
                       fix=f"Upgrade to {fixes[-1]} or later." if fixes else "No fixed version published.")
