"""Heuristics for backdoors, stealers and weak build pipelines.

A match is a reason for a person to look, not proof. Files are read as text, never run.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import PurePosixPath

from .model import Finding

JS = {".js", ".cjs", ".mjs", ".jsx", ".ts", ".tsx", ".cts", ".mts", ".vue", ".svelte"}
PY = {".py", ".pyw", ".pth", ".ipynb"}
SH = {".sh", ".bash", ".zsh", ".ksh", ".mk"}
PS = {".ps1", ".psm1", ".psd1", ".bat", ".cmd"}
PHP = {".php", ".phtml", ".phar", ".inc"}
JVM = {".java", ".kt", ".kts", ".groovy", ".gradle", ".scala", ".jsp", ".jspx"}
OTHER = {".rb", ".gemspec", ".rake", ".go", ".rs", ".cs", ".aspx", ".ashx", ".c", ".cc", ".cpp", ".h", ".pl",
         ".lua", ".swift", ".yml", ".yaml", ".json", ".toml", ".html", ".htm", ".sql", ".tf", ".xml", ".csproj"}
NAMED = {"Dockerfile", "Makefile", "Jenkinsfile", "Rakefile", "Gemfile", "Containerfile", ".bashrc", ".profile"}
CODE = JS | PY | SH | PS | PHP | JVM | OTHER
SCRIPTY = CODE - {".html", ".htm", ".sql", ".xml"}

NETWORK = re.compile(
    r"\bfetch\s*\(|axios|XMLHttpRequest|https?\.(?:request|get)\s*\(|require\(['\"](?:node:)?(?:https?|net|dns)['\"]\)"
    r"|from ['\"](?:node:)?(?:https?|net|dns)['\"]|requests\.(?:post|get|put)|urllib|httpx|aiohttp|http\.client"
    r"|socket\.|curl\b|wget\b|Invoke-WebRequest|net/http|HttpClient|Net::HTTP")
ENV_READ = re.compile(r"process\.env|os\.environ|os\.getenv|\$_ENV|ENV\[|Environ\(\)|\.npmrc|\.aws/credentials|id_rsa")


@dataclass(frozen=True)
class Rule:
    id: str
    severity: str
    title: str
    pattern: re.Pattern
    fix: str
    exts: frozenset = frozenset(SCRIPTY)
    also: re.Pattern | None = None      # must appear elsewhere in the same file
    escalate: re.Pattern | None = None  # raises the severity to high when present
    in_packages: bool = True            # precise enough to run on third-party code
    secret: bool = False                # hide string literals in the evidence
    hints: tuple = ()                   # the slow pattern only runs if one of these is in the lower-cased text


def _r(p, flags=0):
    return re.compile(p, flags)


REMOVE = "Find out who added this and why. Until that is clear, treat it as hostile and do not run it."
_DECODE = (r"(?:atob\s*\(|b64decode|base64_decode|a85decode|unhexlify|marshal\.loads|zlib\.decompress|gzinflate|str_rot13"
           r"|Buffer\.from\s*\([^)\n]{0,300},\s*['\"](?:base64|hex)['\"]|fromCharCode|bytes\.fromhex|Base64\.decode64)")
_EXEC = r"(?<![\w.$])(?:eval|exec|execSync|Function|instance_eval|vm\.runIn\w+|(?:builtins|__builtins__|globalThis|window|global)\.(?:eval|exec))"

RULES = [
    Rule("decode-and-execute", "critical", "Decodes hidden text and runs it as code",
         _r(_EXEC + r"\s*\(?\s*[^;\n]{0,160}?" + _DECODE + r"|\bassert\s*\(\s*@?(?:base64_decode|gzinflate|str_rot13)"), REMOVE,
         hints=("atob", "decode", "unhexlify", "marshal", "decompress", "gzinflate", "rot13", "buffer.from", "fromcharcode", "fromhex")),
    Rule("download-and-execute", "critical", "Downloads text and runs it as code",
         _r(_EXEC + r"\s*\(\s*[^;\n]{0,80}?(?:requests\.get|urlopen|fetch\s*\(|axios|file_get_contents\s*\(\s*['\"]https?:|httpx\.get)"
            r"|(?i:(?:IEX|Invoke-Expression)\b[^\n]{0,120}(?:DownloadString|Invoke-WebRequest|iwr\b|irm\b))"
            r"|(?i:\b(?:DownloadString|iwr|irm)\b[^\n]{0,200}\|\s*(?:IEX|Invoke-Expression)\b)"), REMOVE,
         hints=("exec", "eval", "function", "iex", "invoke-expression")),
    Rule("reverse-shell", "critical", "Opens a remote shell to another machine",
         _r(r"/dev/(?:tcp|udp)/[\w.$\{\}-]{1,100}/|\b(?:nc|ncat|netcat)\b[^\n|;]{0,60}\s-(?:e|c)\s*\S*(?:sh|cmd)\b"
            r"|socket\.socket[^\n]{0,300}(?:pty\.spawn|subprocess\.(?:call|Popen))"
            r"|\bspawn\s*\(\s*['\"](?:/bin/(?:ba)?sh|cmd(?:\.exe)?)['\"][^\n]{0,200}\.pipe\s*\("), REMOVE,
         hints=("/dev/tcp", "/dev/udp", "nc ", "ncat", "netcat", "socket.socket", "spawn")),
    Rule("reverse-shell", "critical", "Connects a network socket to a command shell",
         _r(r"os\.dup2\s*\([^)\n]{0,60}fileno"), REMOVE, frozenset(PY),
         also=_r(r"\A(?=[\s\S]*?\.connect\s*\()(?=[\s\S]*?(?:['\"]/bin/(?:ba|z)?sh|pty\.spawn))"), hints=("os.dup2",)),
    Rule("web-shell", "critical", "Runs commands taken straight from a web request",
         _r(r"\b(?:eval|assert|system|exec|shell_exec|passthru|popen|proc_open)\s*\(\s*[^;\n]{0,60}\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\b"
            r"|\.exec\s*\(\s*request\.getParameter"
            r"|\b(?:exec|execSync|eval|spawn)\s*\(\s*(?:`[^`\n]{0,80}\$\{)?\s*req(?:uest)?\.(?:query|body|params|headers|cookies)\b"
            r"|\b(?:eval|exec|os\.system|os\.popen|subprocess\.\w+)\s*\(\s*request\.(?:args|form|json|values|headers|cookies|GET|POST)\b"),
         "Remove it. If this was ever deployed, investigate that server as compromised.",
         hints=("$_", "getparameter", "req.", "request.")),
    Rule("encoded-powershell", "critical", "Runs a hidden, encoded PowerShell command",
         _r(r"powershell(?:\.exe)?[^\n]{0,120}\s-e(?:nc|ncodedcommand|c)?\s+['\"]?[A-Za-z0-9+/=]{40,}", re.I), REMOVE, hints=("powershell",)),
    Rule("crypto-miner", "critical", "Contains a crypto-mining connection",
         _r(r"stratum\+(?:tcp|ssl)://|\bxmrig\b|coinhive", re.I), REMOVE, hints=("stratum+", "xmrig", "coinhive")),
    Rule("invisible-payload", "critical", "Long run of invisible characters, used to hide code",
         _r("[\ufe00-\ufe0f\U000e0100-\U000e01ef\U000e0000-\U000e007f]{12,}"), REMOVE, frozenset(CODE)),
    Rule("bidi-control", "high", "Invisible text-direction characters make code read differently from how it runs",
         _r("[\u202a-\u202e\u2066-\u2069]"), "Remove the invisible characters and review the line again.",
         frozenset(CODE - {".json"}), in_packages=False),
    Rule("obfuscated-code", "high", "Code was deliberately made unreadable",
         _r(r"(?:_0x[a-f0-9]{4,6}\b[^\n]{0,200}?){6}"), "Ask for the readable source, or remove it.", hints=("_0x",)),
    Rule("environment-theft", "high", "Collects every environment variable in a file that also uses the network",
         _r(r"JSON\.stringify\s*\(\s*process\.env\s*[,)]|(?:json\.dumps|str|urlencode)\s*\(\s*(?:dict\s*\(\s*)?os\.environ\s*[,)]"
            r"|\b(?:data|json|params|body|content)\s*[=:]\s*(?:dict\s*\(\s*)?(?:os\.environ|process\.env)\s*[,)}\n]"
            r"|\b(?:env|printenv)\s*\|\s*(?:base64|curl|nc)\b"),
         "Check where the values are sent. If they left your systems, rotate every secret in that environment.", also=NETWORK,
         hints=("process.env", "os.environ", "env")),
    Rule("credential-theft", "medium", "Reads credential files in a file that also uses the network",
         _r(r"['\"/~](?:\.npmrc|\.pypirc|\.git-credentials|\.aws/credentials|\.ssh/id_\w+|\.kube/config"
            r"|\.docker/config\.json)\b|Login Data['\"]|wallet\.dat"),
         "Check where the contents go. Rotate the credentials if they were sent anywhere.",
         frozenset(SCRIPTY - {".yml", ".yaml", ".json", ".toml", ".tf"}), also=NETWORK,
         hints=(".npmrc", ".pypirc", ".git-credentials", ".aws/", ".ssh/", ".kube/", ".docker/", "login data", "wallet.dat")),
    Rule("exfiltration-endpoint", "medium", "Talks to a service that attackers often use to collect stolen data",
         _r(r"(?:discord(?:app)?\.com/api/webhooks/|api\.telegram\.org/bot|webhook\.site/|\.requestbin\.|pipedream\.net"
            r"|pastebin\.com/raw|\.ngrok(?:-free)?\.(?:io|app)|\.oastify\.com|\.interact\.sh|\.oast\.(?:fun|live|pro|site)"
            r"|transfer\.sh/|\.burpcollaborator\.net)", re.I),
         "Confirm that you own this destination and what is sent to it.", escalate=ENV_READ,
         hints=("webhook", "telegram", "requestbin", "pipedream", "pastebin", "ngrok", "oastify", "interact.sh", ".oast.",
                "transfer.sh", "burpcollab")),
    Rule("hardcoded-login", "medium", "Compares a password with a fixed value, a possible hidden login",
         _r(r"\b(?:\w*(?:password|passwd|passphrase|master_?key|backdoor))\s*(?:={2,3}|\.equals\s*\()\s*(['\"])(?!\1)[^'\"\n]{4,}\1"
            r"|(['\"])[^'\"\n]{4,}\2\.equals\s*\(\s*\w*(?:password|passwd)", re.I),
         "Check it against a hashed secret from your secret store.",
         frozenset(SCRIPTY - {".json", ".yml", ".yaml", ".toml"}), in_packages=False, secret=True,
         hints=("pass", "master", "backdoor")),
    Rule("tls-check-disabled", "medium", "Turns off certificate checks, so traffic can be intercepted",
         _r(r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\W{1,4}0|\bverify\s*=\s*False\b|InsecureSkipVerify\s*:\s*true"
            r"|CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)|ssl\._create_unverified_context"),
         "Turn verification back on. Add your internal CA if that is why it was off.", in_packages=False),
    Rule("pipe-to-shell", "medium", "Runs a downloaded script without checking it",
         _r(r"\b(?:curl|wget)\b[^\n|;&]{0,300}\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b|\b(?:ba|z)?sh\s+<\(\s*(?:curl|wget)|\bsh\s+-c\s+[\"']?\$\((?:curl|wget)"),
         "Download a fixed version and check its checksum before running it."),
]

RISKY_HOOK = re.compile(r"curl|wget|powershell|\biwr\b|base64|https?://|/dev/tcp|\beval\b", re.I)
SETUP_RISK = re.compile(r"urlopen|requests\.(?:get|post)|socket\.socket|os\.system|os\.popen|subprocess\.\w+\s*\(")
HOOKS = ("preinstall", "install", "postinstall")
SECRETS = re.compile(
    r"gh[pousr]_\w{20,}|github_pat_\w{20,}|npm_\w{20,}|AKIA[0-9A-Z]{16}|xox[abpr]-[\w-]{10,}|sk-[\w-]{20,}|glpat-[\w-]{20,}"
    r"|eyJ[\w-]{10,}\.[\w-]{10,}\.[\w-]+|(?<=webhooks/)[\w/-]+|(?<=/bot)\d+:[\w-]+|(?<=://)[^/\s:@]+:[^/\s@]+(?=@)")


def clean(text: str, secret=False, width=160) -> str:
    """Make a snippet safe to show: mask credentials, expose invisible characters."""
    text = SECRETS.sub("[masked]", text)
    if secret:
        text = re.sub(r"(['\"]).*?\1", "'[masked]'", text)
    text = "".join(c if c.isprintable() else " " if c in "\t\n\r" else f"<U+{ord(c):04X}>" for c in text[:width * 2])
    return text.strip()[:width]


def is_code(path: str, text_start: str = "") -> bool:
    p = PurePosixPath(path)
    return p.suffix.lower() in CODE or p.name in NAMED or p.name.startswith("Dockerfile") or text_start.startswith("#!")


def _line(text, pos):
    return text.count("\n", 0, pos) + 1


def scan_code(path: str, text: str, package=False) -> list[Finding]:
    p = PurePosixPath(path)
    ext = p.suffix.lower()
    out = []
    lower, ascii_only = text.lower(), text.isascii()
    for rule in RULES:
        if rule.hints and not any(h in lower for h in rule.hints):
            continue
        if ascii_only and rule.id in ("bidi-control", "invisible-payload"):
            continue
        if ext in CODE and ext not in rule.exts or package and not rule.in_packages:
            continue
        seen = set()
        for m in rule.pattern.finditer(text):
            if rule.also and not rule.also.search(text):
                break
            start = text.rfind("\n", 0, m.start()) + 1
            before = text[start:m.start()].strip()
            if before.startswith(("#", "//", "* ")) and rule.id not in ("bidi-control", "invisible-payload"):
                continue
            sev = "high" if rule.escalate and rule.escalate.search(text) else rule.severity
            if rule.id == "credential-theft" and len({x[0].strip("'\"/~") for x in rule.pattern.finditer(text)}) > 1:
                sev = "high"            # tools read their own login file; thieves collect several
            end = text.find("\n", m.end())
            whole = text[start:end if end >= 0 else None]
            shown = whole if len(whole) <= 200 else text[max(start, m.start() - 20):m.end() + 60]
            if (start, shown) in seen:
                continue
            seen.add((start, shown))
            out.append(Finding("code", rule.id, sev, rule.title, path, _line(text, m.start()),
                               clean(shown, rule.secret), rule.fix))
            if len(seen) >= 500:
                break
    if p.name == "package.json":
        out += _hooks(path, text)
    elif p.name == "setup.py" and (m := SETUP_RISK.search(text)):
        out.append(Finding("code", "install-script", "medium", "setup.py runs commands or uses the network during install",
                           path, _line(text, m.start()), clean(m[0]), "Read what it does before installing."))
    elif ext == ".pth" and (m := re.search(r"^import[ \t].{0,300}", text, re.M)):
        loud = re.search(r"exec\s*\(|base64|subprocess|os\.system|urllib|requests|socket", m[0])
        out.append(Finding("code", "python-autorun", "high" if loud else "medium", ".pth file runs code every time Python starts",
                           path, _line(text, m.start()), clean(m[0]), REMOVE))
    elif path.endswith(".vscode/tasks.json") and (m := re.search(r'"runOn"\s*:\s*"folderOpen"', text)):
        out.append(Finding("code", "editor-autorun", "high", "Runs a command as soon as the folder is opened in VS Code",
                           path, _line(text, m.start()), clean(m[0]), "Remove runOn, so that a person starts the task."))
    return out


def _hooks(path, text):
    try:
        scripts = json.loads(text).get("scripts") or {}
        items = [(h, str(scripts[h])) for h in HOOKS if h in scripts]
    except (ValueError, AttributeError, TypeError):
        return []
    out = []
    for hook, cmd in items:
        risky = RISKY_HOOK.search(cmd)
        out.append(Finding("code", "install-script", "high" if risky else "medium" if re.search(r"node\s+-e|python\d?\s+-c", cmd) else "low",
                           f"npm {hook} script runs automatically on install" +
                           (" and downloads or evaluates code" if risky else ""),
                           path, _line(text, max(text.find(f'"{hook}"'), 0)), clean(f"{hook}: {cmd}"),
                           "Read the script. Install with --ignore-scripts where you can."))
    return out


def scan_workflow(path: str, text: str, trusted_owners=()) -> list[Finding]:
    """GitHub Actions workflows and action definitions."""
    out = []

    def add(rule, sev, title, pos, evidence, fix):
        out.append(Finding("pipeline", rule, sev, title, path, _line(text, pos), clean(evidence), fix))

    code = re.sub(r"(?m)^\s*#.*$", lambda m: " " * len(m[0]), text)
    trigger = re.search(r"\b(pull_request_target|workflow_run)\b", code)
    if trigger:
        m = re.search(r"ref:.*github\.(?:event\.(?:pull_request\.(?:head|merge_commit)|workflow_run\.head)|head_ref).*", code)
        if m:
            add("untrusted-checkout", "critical", "Runs a contributor's code with access to your secrets", m.start(), m[0],
                f"Use the pull_request trigger instead of {trigger[1]}, or do not check out the contributor's code.")
    for m in re.finditer(r"(?m)^.*\$\{\{[^}\n]*github\.(?:head_ref|event\.(?:issue|pull_request|comment|review|review_comment"
                         r"|discussion|head_commit|workflow_run)\.(?:title|body|message|head\.ref|head_branch|head\.label))\b[^}\n]*\}\}.*$", code):
        key = re.match(r"\s*(?:-\s+)?([\w-]+):", m[0])
        if key and key[1] not in ("run", "script"):     # env values and conditions are safe
            continue
        add("workflow-injection", "high", "Text written by outsiders is pasted into a script", m.start(), m[0],
            "Pass the value through env: and use the quoted shell variable.")
    for m in re.finditer(r"(?m)^\s*(?:-\s*)?uses:\s*['\"]?([^\s'\"#]+)", code):
        ref = m[1]
        if ref.startswith("./"):
            continue
        if ref.startswith("docker://"):
            if "@sha256:" not in ref:
                add("unpinned-action", "medium", "Container image can change without notice", m.start(), ref, "Pin it by sha256 digest.")
            continue
        name, _, version = ref.partition("@")
        if re.fullmatch(r"[0-9a-f]{40}", version):
            continue
        owner = name.split("/")[0].lower()
        trusted = owner in {"actions", "github", *(o.lower() for o in trusted_owners)}
        add("unpinned-action", "low" if trusted else "medium", "Third-party action can change without notice", m.start(), ref,
            "Pin it to a full 40-character commit SHA.")
    return out
