"""Remembers when each finding was first reported, so an old problem is shown as still open and not as new."""
from __future__ import annotations

import json
from datetime import date, timedelta
from pathlib import Path

KEEP_DAYS = 365     # how long a fixed finding is remembered, in case it comes back


def load(path: Path) -> dict:
    """{repository: {finding ID: {"first": day, "last": day, "open": bool}}}. Raises ValueError if the file is damaged."""
    if not path.is_file():
        return {}
    data = json.loads(path.read_text("utf-8"))
    for entries in data.values() if isinstance(data, dict) else [None]:
        if not isinstance(entries, dict):
            raise ValueError("not a history file")
        for e in entries.values():
            date.fromisoformat(e["first"]), date.fromisoformat(e["last"]), e["open"]
    return data


def update(results, history: dict, today: date) -> dict:
    """Mark every finding as new, open or returned, and give back the updated history."""
    day, oldest = today.isoformat(), (today - timedelta(days=KEEP_DAYS)).isoformat()
    out = {repo: dict(entries) for repo, entries in history.items()}
    for r in results:
        entries = out.setdefault(r.name, {})
        if not r.error:                             # after a failed scan, a missing finding is not a fixed one
            for fid, e in entries.items():
                entries[fid] = {**e, "open": False}
        before = history.get(r.name, {})
        for f in r.findings:
            old = before.get(f.fingerprint)
            f.status = "new" if not old else "open" if old["open"] else "returned"
            f.first_seen = old["first"] if old else day
            entries[f.fingerprint] = {"first": f.first_seen, "last": day, "open": True}
    kept = {repo: {k: e for k, e in entries.items() if e["open"] or e["last"] >= oldest} for repo, entries in out.items()}
    return {repo: entries for repo, entries in kept.items() if entries}
