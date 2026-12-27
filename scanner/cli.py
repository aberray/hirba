from __future__ import annotations

import argparse
import json
import os
import smtplib
import ssl
import subprocess
import sys
import tempfile
from email.message import EmailMessage
from pathlib import Path

from . import CONFIG_FILE, NAME, VERSION, report
from .core import complete, new_deps, new_findings, scan_tree
from .intel import Intel, LookupFailed, fetch
from .model import SEVERITIES, Config, ConfigError
from .org import scan_org

OK, BLOCKED, USAGE, INCOMPLETE = 0, 1, 2, 3


def log(msg):
    print("".join(c if c.isprintable() else "?" for c in str(msg)), file=sys.stderr, flush=True)


def _git(root, *args, **env):
    r = subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, env={**os.environ, **env})
    if r.returncode:
        raise ConfigError(f"git {args[0]} failed: {r.stderr.strip()[:200]}")
    return r.stdout.strip()


def export_tree(root: Path, ref: str, dest: Path):
    """Write another commit's files to dest without touching the checkout or its index."""
    if ref.startswith("-"):
        raise ConfigError("bad base ref")
    try:
        commit = _git(root, "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}")
    except ConfigError:
        raise ConfigError(f"base {ref!r} is not in this checkout. Use fetch-depth: 0 in actions/checkout.") from None
    index = str(dest.parent / "index")
    _git(root, "read-tree", commit, GIT_INDEX_FILE=index)
    _git(root, "-c", "core.symlinks=false", "checkout-index", "-a", f"--prefix={dest}/", GIT_INDEX_FILE=index)


def write_reports(out: Path, results, target, md, notes):
    out.mkdir(parents=True, exist_ok=True)
    for name, text in (("report.json", report.to_json(results, target, notes)), ("report.md", md),
                       ("report.html", report.html_report(results, target, notes))):
        (out / name).write_text(text, "utf-8")
    log(f"reports written to {out}")


def _escape(s, prop=False):
    s = str(s).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    return s.replace(":", "%3A").replace(",", "%2C") if prop else s


def github_output(md, blocking, out):
    if path := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(path, "a", encoding="utf-8") as f:
            f.write(md[:900_000])
    if path := os.environ.get("GITHUB_OUTPUT"):
        with open(path, "a", encoding="utf-8") as f:
            f.write(f"blocking={len(blocking)}\nreport={str(out).splitlines()[0]}\n")
    for f in blocking[:10]:
        print(f"::error file={_escape(f.file, True)},line={max(f.line, 1)},title={_escape(f'{f.severity}: {f.rule}', True)}"
              f"::{_escape(' '.join(filter(None, [f.package, f.version, f.title, f.fix])))}")


def cmd_scan(a):
    root = Path(a.path).resolve()
    if not root.is_dir():
        raise ConfigError(f"{a.path} is not a directory")
    target = a.name or root.name
    with tempfile.TemporaryDirectory() as tmp:
        base_root = None
        if a.base:
            base_root = Path(tmp) / "base"
            base_root.mkdir()
            export_tree(root, a.base, base_root)
        # On a pull request, only the already-merged settings count. Otherwise a pull request could excuse itself.
        cfg = Config.load(Path(a.config) if a.config else (base_root or root) / CONFIG_FILE)
        if a.fail_on:
            cfg.fail_on = a.fail_on
        head = scan_tree(root, target, cfg)
        base = scan_tree(base_root, target, cfg) if base_root else None
    intel = None if a.offline else Intel()
    notes, incomplete = [], False
    fresh = new_deps(head, base) if base else head.deps
    look = [] if a.offline or a.inspect == "none" else head.deps if a.inspect == "all" else fresh if base else []
    try:
        complete(head, cfg, intel, look)
        if base:
            complete(base, cfg, intel)
    except LookupFailed as e:
        incomplete = True
        notes.append(f"Not verified: vulnerability data could not be fetched ({e}). Run the check again.")
        head.findings, head.suppressed = [f for f in head.findings if f.kind in ("code", "pipeline", "coverage")], []
        complete(head, cfg)
        if base:
            base.findings = [f for f in base.findings if f.kind in ("code", "pipeline", "coverage")]
            complete(base, cfg)
    if a.offline:
        notes.append("Offline: dependencies were not checked for known vulnerabilities.")
    notes += head.warnings
    if base:
        total = len(head.findings)
        head.findings = new_findings(head, base)
        if total > len(head.findings):
            notes.append(f"{total - len(head.findings)} older findings are already on the base branch and do not block this change.")
    limit = SEVERITIES.index(cfg.fail_on)
    blocking = [f for f in head.findings if SEVERITIES.index(f.severity) <= limit]
    md = report.markdown([head], f"{NAME} security check", blocking if base else None, notes)
    out = Path(a.out)
    write_reports(out, [head], target, md, notes)
    if a.github:
        github_output(md, blocking, out)
    for line in report.terminal([head]):
        log(line)
    for n in notes:
        log(n)
    log(f"{len(head.findings)} findings, {len(blocking)} blocking (at or above {cfg.fail_on})")
    return INCOMPLETE if incomplete else BLOCKED if blocking else OK


def cmd_org(a):
    token = os.environ.get("GITHUB_TOKEN", "")
    cfg = Config.load(Path(a.config or CONFIG_FILE))
    results, notes = scan_org(a.org, token, cfg, a.include, a.exclude, log)
    if not results:
        raise ConfigError("no repositories found. Check the organisation name and what the token can see.")
    md = report.markdown(results, f"{NAME}: {a.org}", notes=notes)
    write_reports(Path(a.out), results, a.org, md, notes)
    if a.github and (path := os.environ.get("GITHUB_STEP_SUMMARY")):
        with open(path, "a", encoding="utf-8") as f:
            f.write(md[:900_000])
    for n in notes:
        log(n)
    return INCOMPLETE if any(r.error for r in results) else OK


def _send_email(subject, text):
    env = {k: os.environ.get(k, "").strip() for k in ("SMTP_HOST", "SMTP_PORT", "SMTP_USER", "SMTP_PASSWORD", "EMAIL_FROM", "EMAIL_TO")}
    missing = [k for k in ("SMTP_HOST", "EMAIL_FROM", "EMAIL_TO") if not env[k]]
    if missing:
        raise ConfigError(f"not set: {', '.join(missing)}")
    msg = EmailMessage()
    msg["Subject"], msg["From"], msg["To"] = subject, env["EMAIL_FROM"], env["EMAIL_TO"]
    msg.set_content(text)
    port, tls = int(env["SMTP_PORT"] or 587), ssl.create_default_context()
    try:
        with (smtplib.SMTP_SSL(env["SMTP_HOST"], port, timeout=30, context=tls) if port == 465
              else smtplib.SMTP(env["SMTP_HOST"], port, timeout=30)) as s:
            if port != 465:
                s.starttls(context=tls)     # refuses to go on unencrypted
            if env["SMTP_USER"]:
                s.login(env["SMTP_USER"], env["SMTP_PASSWORD"])
            refused = s.send_message(msg)
    except (smtplib.SMTPException, OSError) as e:
        raise ConfigError(f"the mail server did not accept the message ({type(e).__name__})") from None
    if refused:
        raise ConfigError(f"the mail server refused {len(refused)} of the recipients")


def cmd_notify(a):
    data = json.loads(Path(a.report).read_text("utf-8"))
    state_file = Path(a.state) if a.state else None
    if a.channel == "email":
        seen = {}
        if state_file and state_file.is_file():
            try:
                seen = json.loads(state_file.read_text("utf-8"))
            except ValueError:
                log("the alert history is unreadable, so every urgent finding counts as new")
        subject, text, state = report.urgent_email(data, seen, link=a.link)
        print(f"Subject: {subject}\n\n{text}" if subject else "No new urgent findings, so no email is needed.")
    else:
        subject, text, state = "slack", report.chat(data, link=a.link), None
        print(text)
    if not a.send:
        log("Preview only. Nothing was sent. Add --send to send it.")
        return OK
    if a.channel == "email":
        if subject:
            _send_email(subject, text)
            log("sent")
        if state_file:                      # only after a successful send, so a failed alert is tried again
            state_file.parent.mkdir(parents=True, exist_ok=True)
            state_file.write_text(json.dumps(state), "utf-8")
        return OK
    url = os.environ.get("SLACK_WEBHOOK_URL", "")
    if not url.startswith("https://"):
        raise ConfigError("SLACK_WEBHOOK_URL is not set to an https address")
    try:
        fetch(url, {"text": text}, tries=1)
    except LookupFailed:
        raise ConfigError("Slack did not accept the report") from None     # the address is a secret
    log("sent")
    return OK


def main(argv=None):
    p = argparse.ArgumentParser(prog=NAME, description="Finds vulnerable libraries, malicious packages and backdoor-like code.")
    p.add_argument("--version", action="version", version=f"{NAME} {VERSION}")
    sub = p.add_subparsers(required=True)
    s = sub.add_parser("scan", help="scan one repository or folder")
    s.add_argument("path", nargs="?", default=".")
    s.add_argument("--base", help="only report what is new compared with this commit")
    s.add_argument("--inspect", choices=["new", "all", "none"], default="new",
                   help="look inside published npm/PyPI packages: those added since --base (default), all, or none")
    s.add_argument("--fail-on", choices=SEVERITIES, help="lowest severity that gives exit code 1")
    s.add_argument("--offline", action="store_true", help="code checks only")
    s.add_argument("--name", help="name shown in the report")
    s.set_defaults(run=cmd_scan)
    o = sub.add_parser("org", help="scan every repository in a GitHub organisation (token in GITHUB_TOKEN)")
    o.add_argument("org")
    o.add_argument("--include", action="append", default=[], metavar="GLOB")
    o.add_argument("--exclude", action="append", default=[], metavar="GLOB")
    o.set_defaults(run=cmd_org)
    for x in (s, o):
        x.add_argument("--config", help=f"settings file (default: {CONFIG_FILE})")
        x.add_argument("--out", default=f"{NAME}-report", help="report folder")
        x.add_argument("--github", action="store_true", help="write a GitHub Actions summary")
    n = sub.add_parser("notify", help="preview the Slack summary or the urgent email for a report.json; --send sends it")
    n.add_argument("report")
    n.add_argument("--channel", choices=["slack", "email"], default="slack")
    n.add_argument("--state", help="file that remembers which urgent findings were already emailed")
    n.add_argument("--link", default="", help="address of the full report")
    n.add_argument("--send", action="store_true", help="send it, using SLACK_WEBHOOK_URL or the SMTP_ and EMAIL_ variables")
    n.set_defaults(run=cmd_notify)
    a = p.parse_args(argv)
    try:
        return a.run(a)
    except (ConfigError, LookupFailed) as e:
        log(f"error: {e}")
        return USAGE if isinstance(e, ConfigError) else INCOMPLETE
