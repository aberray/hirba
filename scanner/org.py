"""Scan every repository in a GitHub organisation. Read-only: it lists and clones, nothing else."""
from __future__ import annotations

import base64
import fnmatch
import json
import os
import re
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import quote

from . import CONFIG_FILE
from .core import Result, complete, scan_tree
from .intel import Intel, LookupFailed, fetch
from .model import Config, ConfigError

API = os.environ.get("GITHUB_API_URL", "https://api.github.com")
SERVER = os.environ.get("GITHUB_SERVER_URL", "https://github.com")


def list_repos(org: str, token: str) -> list[dict]:
    headers = {"X-GitHub-Api-Version": "2022-11-28", "Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    out, page = [], 1
    while True:
        batch = json.loads(fetch(f"{API}/orgs/{quote(org, safe='')}/repos?type=all&per_page=100&page={page}", headers=headers))
        out += batch
        if len(batch) < 100:
            return out
        page += 1


def _clone(url: str, dest: Path, token: str):
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1"}
    if token:   # through the environment, so the token is never in the process list or in .git/config
        cred = base64.b64encode(f"x-access-token:{token}".encode()).decode()
        env |= {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": f"http.{SERVER}/.extraheader",
                "GIT_CONFIG_VALUE_0": f"AUTHORIZATION: basic {cred}"}
    r = subprocess.run(["git", "clone", "--quiet", "--depth=1", "--no-tags", "--single-branch", "-c", "core.symlinks=false",
                        "--", url, str(dest)], env=env, capture_output=True, text=True, timeout=900)
    if r.returncode:
        raise RuntimeError((r.stderr.strip().splitlines() or ["clone failed"])[-1][:200])


def scan_org(org, token, cfg: Config, include=(), exclude=(), log=print, workers=4):
    everything = list_repos(org, token)
    notes, todo = [], []
    archived = [r["name"] for r in everything if r.get("archived")]
    for r in everything:
        name = r["name"]
        if r.get("archived") or r.get("disabled"):      # not "size": GitHub reports 0 for new repositories that have code
            continue
        if include and not any(fnmatch.fnmatch(name, p) for p in include) or any(fnmatch.fnmatch(name, p) for p in exclude):
            continue
        todo.append(r)
    if archived:
        notes.append(f"{len(archived)} archived repositories were skipped.")
    if not token:
        notes.append("No token was given, so only public repositories were scanned.")

    def offline(r):
        try:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp) / "repo"
                _clone(r["clone_url"], root, token)
                own = Config.load(root / CONFIG_FILE)
                own.internal_packages = own.internal_packages + cfg.internal_packages
                own.trusted_registries = own.trusted_registries + cfg.trusted_registries
                own.trusted_action_owners = own.trusted_action_owners + cfg.trusted_action_owners + [org]
                own.ignore = own.ignore + cfg.ignore
                log(f"scanned {r['name']}")
                return scan_tree(root, r["name"], own), own
        except (RuntimeError, OSError, ConfigError, subprocess.TimeoutExpired) as e:
            log(f"FAILED {r['name']}: {type(e).__name__}")
            return Result(r["name"], error=re.sub(r"\s+", " ", str(e))[:200]), cfg

    with ThreadPoolExecutor(workers) as pool:
        pairs = list(pool.map(offline, todo))
    intel = Intel()
    for res, own in pairs:
        if res.error:
            continue
        try:
            complete(res, own, intel)
        except LookupFailed as e:
            complete(res, own)
            res.error = f"vulnerability lookup failed ({e})"
    failed = [r.name for r, _ in pairs if r.error]
    notes.insert(0, f"Scanned {len(pairs) - len(failed)} of {len(everything)} repositories.")
    if failed:
        notes.append(f"Incomplete: {len(failed)} repositories could not be fully scanned ({', '.join(failed[:10])}).")
    return [r for r, _ in pairs], notes + intel.warnings
