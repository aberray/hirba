"""Findings, configuration and ranking."""
from __future__ import annotations

import fnmatch
import hashlib
import re
import tomllib
from dataclasses import asdict, dataclass, field
from datetime import date
from pathlib import Path

from . import CONFIG_FILE

SEVERITIES = ["critical", "high", "medium", "low"]
URGENCIES = ["now", "this week", "this month", "backlog"]


@dataclass(frozen=True)
class Dep:
    ecosystem: str          # OSV ecosystem name
    name: str
    version: str
    file: str
    dev: bool = False
    source: str = ""        # download location, when the lockfile records it


@dataclass
class Finding:
    kind: str               # vulnerability | malicious-package | code | pipeline | coverage
    rule: str
    severity: str
    title: str
    file: str
    line: int = 0
    evidence: str = ""
    fix: str = ""
    package: str = ""
    version: str = ""
    aliases: list = field(default_factory=list)
    exploited: bool = False     # listed in CISA KEV
    epss: float | None = None   # probability of exploitation in the next 30 days
    dev: bool = False
    urgency: str = ""
    occurrence: int = 0
    status: str = ""            # new | open | returned, only known in an organisation scan
    first_seen: str = ""        # the day it was first reported

    @property
    def fingerprint(self) -> str:
        """Identity across scans. Line numbers are left out, so moving code is not 'new'."""
        what = self.package or re.sub(r"\s+", " ", self.evidence)
        raw = "\0".join([self.rule, self.file, what, str(self.occurrence)])
        return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:16]

    def to_dict(self) -> dict:
        return {**asdict(self), "fingerprint": self.fingerprint}


def rank(f: Finding) -> str:
    """Urgency = how soon to act. Severity = how bad it is if it is used."""
    if f.kind == "malicious-package" or f.exploited:
        return "now"
    if f.kind == "code" and f.severity == "critical":
        return "now"
    epss = f.epss or 0
    if epss >= 0.5 and f.severity in ("critical", "high"):
        return "now"
    if f.severity == "critical":
        level = 1
    elif f.severity == "high":
        level = 1 if epss >= 0.1 or f.kind != "vulnerability" else 2
    elif f.severity == "medium":
        level = 2 if epss >= 0.1 else 3
    else:
        level = 3
    if f.dev and f.kind == "vulnerability":
        level = min(level + 1, 3)
    return URGENCIES[level]


def sort_key(f: Finding):
    return (URGENCIES.index(f.urgency), SEVERITIES.index(f.severity), -(f.epss or 0), f.file, f.line)


def finalize(findings: list[Finding]) -> list[Finding]:
    """Number identical findings (so a second copy counts as new), rank and sort."""
    seen: dict = {}
    for f in findings:
        f.occurrence = 0
        key = f.fingerprint
        f.occurrence = seen.get(key, 0)
        seen[key] = f.occurrence + 1
        f.urgency = rank(f)
    return sorted(findings, key=sort_key)


class ConfigError(Exception):
    pass


@dataclass
class Config:
    fail_on: str = "high"
    internal_packages: list = field(default_factory=list)
    trusted_registries: list = field(default_factory=list)
    trusted_action_owners: list = field(default_factory=list)
    exclude_paths: list = field(default_factory=list)
    ignore: list = field(default_factory=list)

    @classmethod
    def load(cls, path: Path | None) -> "Config":
        if path is None or path.is_symlink() or not path.is_file():
            return cls()
        try:
            data = tomllib.loads(path.read_text("utf-8"))
        except (tomllib.TOMLDecodeError, UnicodeDecodeError) as e:
            raise ConfigError(f"{path.name}: {e}") from e
        unknown = set(data) - set(cls.__dataclass_fields__)
        if unknown:
            raise ConfigError(f"{path.name}: unknown setting {', '.join(sorted(unknown))}")
        for key, value in data.items():
            want = str if key == "fail_on" else list
            if not isinstance(value, want):
                raise ConfigError(f"{path.name}: {key} must be a {want.__name__}")
        cfg = cls(**data)
        if cfg.fail_on not in SEVERITIES:
            raise ConfigError(f"fail_on must be one of {', '.join(SEVERITIES)}")
        for item in cfg.ignore:
            if not isinstance(item, dict) or not item.get("id") or not item.get("reason"):
                raise ConfigError("every [[ignore]] needs an id and a reason")
            if "expires" in item and type(item["expires"]) is not date:
                raise ConfigError("ignore.expires must be a date such as 2027-03-31")
        return cfg

    def is_internal(self, name: str) -> bool:
        return any(fnmatch.fnmatchcase(name.lower(), p.lower()) for p in self.internal_packages)

    def ignored(self, f: Finding, today: date | None = None) -> bool:
        today = today or date.today()
        for item in self.ignore:
            if item.get("expires") and item["expires"] < today:
                continue
            if item["id"] not in {f.rule, f.fingerprint, *f.aliases}:
                continue
            if item.get("path") and not fnmatch.fnmatchcase(f.file, item["path"]):
                continue
            if item.get("package") and item["package"] != f.package:
                continue
            return True
        return False


__all__ = ["CONFIG_FILE", "Config", "ConfigError", "Dep", "Finding", "SEVERITIES",
           "URGENCIES", "finalize", "rank", "sort_key"]
