"""Reports: JSON for machines, Markdown for GitHub, HTML for people, a short text for chat."""
from __future__ import annotations

import html
import json
import re
from collections import Counter
from datetime import date, datetime, timezone

from . import NAME, VERSION
from .intel import _vkey
from .model import SEVERITIES, URGENCIES

WHEN = {"now": "Fix now", "this week": "Fix this week", "this month": "Fix this month", "backlog": "Backlog"}


def _age(fs) -> tuple[str, str]:
    """(status, text) for findings shown together. The oldest report counts."""
    known = [f for f in fs if f.status]
    old = [f for f in known if f.status != "new"]
    if not old:
        return ("new", "New") if known else ("", "")
    first = date.fromisoformat(min(f.first_seen for f in old))
    days = (datetime.now(timezone.utc).date() - first).days
    when = "today" if days <= 0 else "yesterday" if days == 1 else f"{days} days ago"
    status = "open" if any(f.status == "open" for f in old) else "returned"
    text = f"{'Still open' if status == 'open' else 'Back again'}, first reported {first.day} {first:%B %Y} ({when})"
    fresh = len(known) - len(old)
    return status, text + (f", {fresh} more {'is' if fresh == 1 else 'are'} new" if fresh else "")


def _tally(rs) -> str:
    """New, still open and back again. Empty when there is no history, as in a pull request check."""
    by = Counter(r["status"] for r in rs if r["status"])
    return " · ".join(f"{label}: {by[s]}" for s, label in (("new", "New"), ("open", "Still open"), ("returned", "Back again"))) if by else ""


def rows(results, findings=None):
    """One row per thing to fix: all flaws in one package version become one upgrade."""
    groups: dict = {}
    for r in results:
        for f in findings if findings is not None else r.findings:
            if f.kind == "vulnerability":
                key = ("v", f.package, f.version, f.dev)
            elif f.kind == "malicious-package":
                key = ("m", f.package, f.version, f.rule)
            elif f.severity in ("medium", "low") and not f.package:
                key = ("g", f.rule, f.severity, f.title)            # one row per kind of problem
            else:
                key = ("c", r.name, f.fingerprint)
            where = f.file + (f":{f.line}" if f.line else "")
            if key[0] == "g":
                where += f"  [ID {f.fingerprint}]"
            groups.setdefault(key, []).append((f, (r.name, where)))
    out = []
    for key, items in groups.items():
        fs = [f for f, _ in items]
        top = min(fs, key=lambda f: (URGENCIES.index(f.urgency), SEVERITIES.index(f.severity), -(f.epss or 0)))
        ids = list(dict.fromkeys(f.rule for f in fs))
        fix, title = top.fix, top.title
        if key[0] == "v":
            versions = [m[1] for f in fs if (m := re.match(r"Upgrade to (\S+)", f.fix))]
            if versions:
                fix = f"Upgrade to {max(versions, key=_vkey)} or later."
                unfixed = {f.rule for f in fs if not f.fix.startswith("Upgrade")}
                if unfixed:
                    fix += f" {len(unfixed)} of these {'has' if len(unfixed) == 1 else 'have'} no fix yet."
            if len(ids) > 1:
                title = f"{len(ids)} known flaws. Most urgent: {title}"
        out.append(dict(urgency=top.urgency, severity=min((f.severity for f in fs), key=SEVERITIES.index),
                        kind=top.kind, name=f"{top.package} {top.version}".strip() or top.rule, title=title, ids=ids, fix=fix,
                        evidence=top.evidence if len(fs) == 1 or key[0] != "g" else "",
                        fingerprint=top.fingerprint if key[0] == "c" else "", exploited=any(f.exploited for f in fs), dev=top.dev,
                        epss=max((f.epss for f in fs if f.epss is not None), default=None),
                        status=_age(fs)[0], age=_age(fs)[1],
                        places=list(dict.fromkeys(p for _, p in items))))
    out.sort(key=lambda r: (URGENCIES.index(r["urgency"]), SEVERITIES.index(r["severity"]), -(r["epss"] or 0), r["name"]))
    return out


def terminal(results):
    for r in rows(results):
        repo, place = r["places"][0]
        more = f" and {len(r['places']) - 1} more" if len(r["places"]) > 1 else ""
        yield f"{WHEN[r['urgency']]:15} {r['severity']:8} {r['name']}: {r['title']}"
        yield f"{'':24} {place}{more}  {r['fix']}"
        if r["evidence"]:
            yield f"{'':24} {r['evidence']}" + (f"  [ID {r['fingerprint']}]" if r["fingerprint"] else "")


def to_json(results, target, notes=()):
    return json.dumps({
        "tool": NAME, "version": VERSION, "target": target, "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "notes": list(notes),
        "repositories": [{"name": r.name, "error": r.error, "files": r.files, "dependencies": len(r.deps), "warnings": r.warnings,
                          "findings": [f.to_dict() for f in r.findings],
                          "ignored": [f.to_dict() for f in r.suppressed]} for r in results],
    }, indent=2)


def _signals(r):
    out = []
    if r["exploited"]:
        out.append("used in real attacks")
    if r["epss"] is not None and r["epss"] >= 0.01:
        out.append(f"{r['epss']:.0%} chance of attack in 30 days")
    if r["dev"]:
        out.append("development only")
    return out


def _md(s):
    """Repository content must not be able to add links, images, mentions or HTML to a report."""
    s = html.escape(str(s), quote=False).replace("\n", " ")
    return re.sub(r"([\\`*_{}\[\]()#+!|~@])", lambda m: f"&#{ord(m[1])};", s)


def markdown(results, title, blocking=None, notes=(), limit=100):
    rs = rows(results)
    by = Counter(r["urgency"] for r in rs)
    out = [f"## {title}", ""]
    if blocking is not None:
        out += [f"**{len(blocking)} new problem{'s' * (len(blocking) != 1)} must be fixed before merging.**" if blocking
                else "**No new blocking problems.**", ""]
    out += [f"> {_md(n)}" for n in notes] + ([""] if notes else [])
    if rs:
        out += [" · ".join(f"{WHEN[u]}: {by[u]}" for u in URGENCIES), ""]
        if tally := _tally(rs):
            out += [tally, ""]
        out += [
                "| When | Severity | What | Where | How to fix |", "|---|---|---|---|---|"]
    for r in rs[:limit]:
        where = ", ".join(_md(p) for _, p in r["places"][:3]) + (f" and {len(r['places']) - 3} more" if len(r["places"]) > 3 else "")
        ids = ", ".join(r["ids"][:4]) + (f" and {len(r['ids']) - 4} more" if len(r["ids"]) > 4 else "")
        what = f"**{_md(r['name'])}**: {_md(r['title'])} ({_md(ids)})"
        if r["evidence"]:
            what += f"<br><code>{_md(r['evidence'])}</code>"
        if r["age"]:
            what = (f"⚠️ **{r['age']}**" if r["status"] != "new" else r["age"]) + f"<br>{what}"
        if s := _signals(r):
            what += f"<br>{_md(', '.join(s))}"
        if r["fingerprint"]:
            what += f"<br>ID {r['fingerprint']}"
        out.append(f"| {WHEN[r['urgency']]} | {r['severity']} | {what} | {where} | {_md(r['fix'])} |")
    if len(rs) > limit:
        out.append(f"\n{len(rs) - limit} more are in the full report.")
    return "\n".join(out) + "\n"


def _load(data: dict):
    from .core import Result
    from .model import Finding
    return [Result(r["name"], [Finding(**{k: v for k, v in f.items() if k != "fingerprint"}) for f in r["findings"]],
                   error=r["error"]) for r in data["repositories"]]


def _repos(r, limit=3):
    names = list(dict.fromkeys(repo for repo, _ in r["places"]))
    return ", ".join(names[:limit]) + (f" and {len(names) - limit} more" if len(names) > limit else "")


def chat(data: dict, limit=8, link="") -> str:
    """Short message for a chat channel: counts and package names only, no code."""
    results = _load(data)
    rs = rows(results)
    by = Counter(r["urgency"] for r in rs)
    safe = lambda s: str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    lines = [safe(f"{NAME} security report for {data['target']}: {len(results)} repositories"),
             ", ".join(f"{WHEN[u].lower()}: {by[u]}" for u in URGENCIES)]
    for u in ("now", "this week"):
        mine = [r for r in rs if r["urgency"] == u]
        if mine:
            lines += ["", f"{WHEN[u]}:"]
        lines += [safe(f"- [{r['severity']}] {r['name']} in {_repos(r)}" + (f". {r['age']}" if r["age"] else "")) for r in mine[:limit]]
        if len(mine) > limit:
            lines.append(f"- and {len(mine) - limit} more")
    if failed := [r.name for r in results if r.error]:
        lines += ["", safe(f"Not fully scanned: {', '.join(failed[:10])}")]
    if link:
        lines += ["", f"Full report: {link}"]
    return "\n".join(lines)


def urgent_email(data: dict, limit=25, link=""):
    """(subject, text) for every open "fix now" finding, new ones first. The subject is empty if there are none."""
    results = _load(data)
    failed = [r.name for r in results if r.error]
    for r in results:
        r.findings = [f for f in r.findings if f.urgency == "now"]
    rs = rows(results)
    if not rs:
        return "", ""
    old = [r for r in rs if r["status"] in ("open", "returned")]
    new = [r for r in rs if r not in old]
    counts = " and ".join(filter(None, [f"{len(new)} new" if new else "", f"{len(old)} still open" if old else ""]))
    title = f"{counts} urgent security problem{'s' * (len(rs) != 1)} in {data['target']}"
    out = [f"{NAME} found {title}.", ""]
    shown = 0
    for heading, group in (("NEW", new), ("STILL OPEN - reported before and not fixed", old)):
        part = group[:limit - shown]
        shown += len(part)
        if part:
            out += [heading, ""]
        for r in part:
            out += [f"[{r['severity']}] {r['name']}"]
            if r in old:
                out.append(f"  {r['age']}")
            out += [f"  {r['title']}", f"  Where: {_repos(r, 10)}", f"  Fix: {r['fix']}"]
            if r["exploited"]:
                out.append("  Attackers are already using this flaw.")
            out.append("")
    if len(rs) > shown:
        out += [f"{len(rs) - shown} more are in the full report.", ""]
    if failed:
        out += [f"Not fully scanned: {', '.join(failed[:10])}", ""]
    if link:
        out.append(f"Full report: {link}")
    return f"[{NAME}] {title}", "\n".join(out)


CSS = """
:root{--bg:#f5f6f4;--card:#fff;--ink:#1b211e;--mute:#5d6862;--line:#d9ded9;--critical:#a3123a;--high:#b34700;--medium:#7a6000;--low:#4d5c66}
@media(prefers-color-scheme:dark){:root{--bg:#141816;--card:#1c211f;--ink:#e8ece9;--mute:#9ba7a0;--line:#303835;--critical:#ff7d9c;--high:#ffa25e;--medium:#e3c34a;--low:#a9b8c2}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 system-ui,sans-serif}
main{max-width:1040px;margin:auto;padding:40px 20px 80px}h1{font-size:30px;line-height:1.2;margin:0 0 6px}h2{font-size:21px;margin:44px 0 12px}
p{margin:0}.mute{color:var(--mute)}.counts{display:grid;grid-template-columns:repeat(4,1fr);gap:1px;background:var(--line);border:1px solid var(--line);margin:28px 0 0}
.counts a{background:var(--card);padding:14px 16px;color:inherit;text-decoration:none}.counts a:hover{text-decoration:underline}.counts b{display:block;font-size:30px;line-height:1.15;font-variant-numeric:tabular-nums}
.note{border:1px solid var(--high);background:var(--card);padding:12px 16px;margin-top:16px}
.item{background:var(--card);border:1px solid var(--line);margin-top:-1px;padding:16px;display:grid;grid-template-columns:84px 1fr;gap:4px 16px}
.item.open,.item.returned{border-left:5px solid var(--high)}.age{display:inline-block;margin:4px 0;padding:2px 8px;font-size:14px;font-weight:650;border:1px solid var(--line)}
.open .age,.returned .age{color:var(--bg);background:var(--high);border-color:var(--high)}.item>div{min-width:0}.sev{font-weight:650;text-transform:capitalize}.critical{color:var(--critical)}.high{color:var(--high)}.medium{color:var(--medium)}.low{color:var(--low)}
.item h3{font-size:17px;margin:0;overflow-wrap:anywhere}code{font:13.5px/1.5 ui-monospace,Menlo,Consolas,monospace;overflow-wrap:anywhere}
pre{margin:8px 0;padding:8px 10px;background:var(--bg);white-space:pre-wrap}.fix{margin-top:6px}details{margin-top:6px}summary{cursor:pointer;color:var(--mute)}ul{margin:6px 0 0;padding-left:20px}
.wrap{overflow-x:auto}table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line)}th,td{text-align:right;padding:9px 12px;border-bottom:1px solid var(--line);font-variant-numeric:tabular-nums}
th:first-child,td:first-child{text-align:left;overflow-wrap:anywhere}th{font-weight:600;color:var(--mute)}
@media(max-width:620px){.counts{grid-template-columns:1fr 1fr}.item{grid-template-columns:1fr}}
"""


def html_report(results, target, notes=()):
    e = lambda s: html.escape(str(s), quote=True)
    rs = rows(results)
    by = Counter(r["urgency"] for r in rs)
    many = len(results) > 1
    out = [f"<!DOCTYPE html><html lang=en><head><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
           f"<meta http-equiv=Content-Security-Policy content=\"default-src 'none';style-src 'unsafe-inline'\">"
           f"<title>{e(target)} security report</title><style>{CSS}</style></head><body><main>",
           f"<h1>Security report: {e(target)}</h1><p class=mute>{datetime.now(timezone.utc):%d %B %Y, %H:%M} UTC. "
           f"{len(results)} {'repositories' if many else 'repository'}, {sum(len(r.deps) for r in results):,} dependencies, "
           f"{sum(r.files for r in results):,} files checked.</p><div class=counts>",
           *(f"<a href='#u{i}'><b>{by[u]}</b>{WHEN[u]}</a>" for i, u in enumerate(URGENCIES)), "</div>"]
    if tally := _tally(rs):
        out.append(f"<p class=mute style='margin-top:12px'>{e(tally)}</p>")
    out += [f"<p class=note>{e(n)}</p>" for n in notes]
    if not rs:
        out.append("<h2>Nothing found</h2><p>No known vulnerabilities or suspicious code in what was checked.</p>")
    for i, u in enumerate(URGENCIES):
        mine = [r for r in rs if r["urgency"] == u]
        if not mine:
            continue
        out.append(f"<h2 id=u{i}>{WHEN[u]}</h2>")
        for r in mine:
            places = [f"{repo}: {p}" if many else p for repo, p in r["places"]]
            out.append(f"<div class='item {r['status']}'><div class='sev {r['severity']}'>{r['severity']}</div><div><h3>{e(r['name'])}</h3>"
                       + (f"<p><span class=age>{e(r['age'])}</span></p>" if r["age"] else "") + f"<p>{e(r['title'])}</p>")
            if r["evidence"]:
                out.append(f"<pre><code>{e(r['evidence'])}</code></pre>")
            if s := _signals(r):
                out.append(f"<p class=mute>{e(', '.join(s).capitalize())}</p>")
            out.append(f"<p class=fix><b>Fix:</b> {e(r['fix'])}</p>")
            if len(places) == 1:
                out.append(f"<p class=mute><code>{e(places[0])}</code></p>")
            else:
                out.append(f"<details><summary>{len(places)} places</summary><ul>" + "".join(f"<li><code>{e(p)}</code>" for p in places) + "</ul></details>")
            if r["fingerprint"]:
                out.append(f"<p class=mute>ID <code>{r['fingerprint']}</code></p>")
            if r["kind"] in ("vulnerability", "malicious-package"):
                out.append(f"<details><summary>{len(r['ids'])} {'advisory' if len(r['ids']) == 1 else 'advisories'}</summary><ul>" + "".join(
                    f"<li><a href='https://osv.dev/list?q={e(x)}' rel=noreferrer>{e(x)}</a>" for x in r["ids"]) + "</ul></details>")
            out.append("</div></div>")
    if many:
        out.append("<h2>Repositories</h2><div class=wrap><table><tr><th>Repository" + "".join(f"<th>{WHEN[u]}" for u in URGENCIES) + "<th>Ignored</tr>")
        counts = {r.name: Counter(x["urgency"] for x in rows([r])) for r in results}
        for r in sorted(results, key=lambda r: ([-counts[r.name][u] for u in URGENCIES], r.name)):
            cells = f"<td colspan=5>Not scanned: {e(r.error)}" if r.error else \
                "".join(f"<td>{counts[r.name][u]}" for u in URGENCIES) + f"<td>{len(r.suppressed)}"
            out.append(f"<tr><td>{e(r.name)}{cells}</tr>")
        out.append("</table></div>")
    hidden = sum(len(r.suppressed) for r in results)
    if hidden:
        out.append(f"<p class=mute style='margin-top:24px'>{hidden} findings are hidden by ignore rules. They are listed in report.json.</p>")
    return "".join(out) + "</main></body></html>"
