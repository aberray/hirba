"""Read dependencies out of lockfiles and manifests. Nothing is installed or executed."""
from __future__ import annotations

import json
import re
import tomllib
from pathlib import PurePosixPath

from .model import Dep


def _npm_lock(text, file):
    data = json.loads(text)
    out = []
    if isinstance(data.get("packages"), dict):                      # v2 / v3
        for path, p in data["packages"].items():
            if "node_modules/" not in path or p.get("link") or not p.get("version"):
                continue
            name = p.get("name") or path.rsplit("node_modules/", 1)[1]
            out.append(Dep("npm", name, p["version"], file,
                           bool(p.get("dev") or p.get("devOptional")), str(p.get("resolved") or "")))
        return out

    stack = [data.get("dependencies") or {}]                        # v1
    while stack:
        for name, p in stack.pop().items():
            version, source = str(p.get("version", "")), str(p.get("resolved") or "")
            if version.startswith("npm:"):
                name, version = version[4:].rsplit("@", 1)
            elif re.match(r"[a-z+]+:", version):
                source = version
            out.append(Dep("npm", name, version, file, bool(p.get("dev")), source))
            if p.get("dependencies"):
                stack.append(p["dependencies"])
    return out


def _yarn_lock(text, file):
    out = []
    for block in re.split(r"\n(?=\S)", text):
        lines = block.strip("\n").splitlines()
        lines = [l for l in lines if l.strip() and not l.startswith("#")]
        if not lines or not lines[0].endswith(":") or lines[0].startswith("__metadata"):
            continue
        body = "\n".join(lines[1:])
        ver = re.search(r'^  version:? "?([^"\s]+)"?', body, re.M)
        if not ver:
            continue
        berry = re.search(r'^  resolution: "(.+?)@(npm|workspace|patch|https?|git)[:@]', body, re.M)
        if berry:
            if berry[2] == "workspace":
                continue
            res = re.search(r'^  resolution: "(.+?)"', body, re.M)[1]
            source = "" if berry[2] in ("npm", "patch") else res[len(berry[1]) + 1:]
            out.append(Dep("npm", berry[1], ver[1], file, False, source))
            continue
        spec = lines[0].rstrip(":").split(",")[0].strip().strip('"')
        name, _, wanted = spec[1:].partition("@")
        name = spec[0] + name
        if wanted.startswith("npm:"):                               # alias@npm:real@range
            name = wanted[4:].rsplit("@", 1)[0] if "@" in wanted[5:] else wanted[4:]
        res = re.search(r'^  resolved "([^"]+)"', body, re.M)
        out.append(Dep("npm", name, ver[1], file, False, res[1] if res else ""))
    return out


def _pnpm_lock(text, file):
    if not re.search(r"^lockfileVersion:", text, re.M):
        raise ValueError("no lockfileVersion")
    out, section = {}, ""
    for line in text.splitlines():
        if re.match(r"\S", line):
            section = line.split(":")[0]
        m = re.match(r"  ['\"]?/?((?:@[^/@\s]+/)?[^/@\s'\"]+)[@/]([^'\"\s]+?)['\"]?:\s*(?:\{\})?$", line)
        if section == "packages" and m:
            version = re.split(r"[(_]", m[2])[0]
            source = version if re.match(r"(https?|git|file)", version) else ""
            out[m[1], version] = Dep("npm", m[1], version, file, False, source)
    return list(out.values())


def _requirements(text, file):
    out = []
    text = re.sub(r"\\\r?\n", " ", text)
    for line in text.splitlines():
        line = re.split(r"(?:^|\s)#", line)[0].strip()
        m = re.match(r"([A-Za-z0-9][\w.\-]*)\s*(?:\[[^\]]*\])?\s*={2,3}\s*([\w.!+\-]+)", line)
        if m:
            out.append(Dep("PyPI", m[1], m[2], file))
            continue
        m = re.match(r"([A-Za-z0-9][\w.\-]*)\s*(?:\[[^\]]*\])?\s*@\s*(\S+)", line)
        if m:
            out.append(Dep("PyPI", m[1], "", file, False, m[2]))
        elif re.match(r"(?:-e\s+)?(?:git\+|https?:)", line):
            url = line.split()[-1]
            egg = re.search(r"egg=([\w.\-]+)", url)
            out.append(Dep("PyPI", egg[1] if egg else url[:120], "", file, False, url))
        elif re.match(r"[A-Za-z0-9][\w.\-]*\s*(\[|[<>~!;]|$)", line):
            out.append(Dep("PyPI", re.match(r"[\w.\-]+", line)[0], "", file))
    return out


def _toml_packages(ecosystem):
    def parse(text, file):
        out = []
        for p in tomllib.loads(text).get("package", []):
            src = p.get("source", "")
            if isinstance(src, dict):                               # uv, poetry
                if any(k in src for k in ("editable", "virtual", "directory", "path", "workspace")):
                    continue
                src = src.get("git") or src.get("url") or src.get("registry") or ""
            elif ecosystem == "crates.io" and not src:              # the crate itself
                continue
            if "version" in p:
                out.append(Dep(ecosystem, p["name"], p["version"], file,
                               p.get("category") == "dev", str(src)))
        return out
    return parse


def _pipfile_lock(text, file):
    data = json.loads(text)
    return [Dep("PyPI", n, str(p["version"]).lstrip("="), file, group == "develop")
            for group in ("default", "develop") for n, p in data.get(group, {}).items() if "version" in p]


def _go_mod(text, file):
    text = re.sub(r"//.*", "", text)
    # Excluded and replaced-away versions are not what is built.
    text = re.sub(r"^(exclude|replace|retract)\s*\([^)]*\)", "", text, flags=re.M)
    text = re.sub(r"^(exclude|replace|retract)\s.*$", "", text, flags=re.M)
    out = [Dep("Go", n, v, file) for n, v in
           re.findall(r"^\s*(?:require\s+)?([\w.\-]+\.[\w.\-]+/\S+)\s+v(\S+)", text, re.M)]
    go = re.search(r"^toolchain go([\d.]+)", text, re.M) or re.search(r"^go (\d+\.\d+\.\d+)", text, re.M)
    if go:
        out.append(Dep("Go", "stdlib", go[1], file))
    return out


def _composer(text, file):
    data = json.loads(text)
    return [Dep("Packagist", p["name"], str(p["version"]).lstrip("v"), file, group == "packages-dev")
            for group in ("packages", "packages-dev") for p in data.get(group) or []]


def _gemfile(text, file):
    out, source = [], ""
    for line in text.splitlines():
        if re.match(r"[A-Z]", line):
            kind, source = line.strip(), ""
        elif line.startswith("  remote:"):
            source = line.split(":", 1)[1].strip()
        else:
            m = re.match(r"    ([\w.\-]+) \(([^)]+)\)$", line)
            if m and kind in ("GEM", "GIT"):
                out.append(Dep("RubyGems", m[1], m[2], file, False, source if kind == "GIT" else ""))
    return out


def _pom(text, file):
    # Regular expressions on purpose: hostile XML must not reach an entity-expanding parser.
    text = re.sub(r"<!--.*?-->", "", text, flags=re.S)
    props = dict(re.findall(r"<([\w.\-]+)>([^<>\s]+)</\1>", text))
    out = []
    for d in re.findall(r"<dependency>(.*?)</dependency>", text, re.S):
        d = re.sub(r"<exclusions>.*?</exclusions>", "", d, flags=re.S)
        get = lambda t: (re.search(rf"<{t}>\s*([^<]+?)\s*</{t}>", d) or [None, ""])[1]
        version = re.sub(r"\$\{([^}]+)\}", lambda m: props.get(m[1], ""), get("version"))
        out.append(Dep("Maven", f"{get('groupId')}:{get('artifactId')}", version, file, get("scope") == "test"))
    return out


def _gradle_lock(text, file):
    return [Dep("Maven", f"{g}:{a}", v, file)
            for g, a, v in re.findall(r"^([\w.\-]+):([\w.\-]+):([^=\s]+)=", text, re.M)]


def _nuget_lock(text, file):
    seen = {}
    for deps in json.loads(text).get("dependencies", {}).values():
        for n, p in deps.items():
            if p.get("resolved"):
                seen[n, p["resolved"]] = Dep("NuGet", n, p["resolved"], file)
    return list(seen.values())


def _csproj(text, file):
    text = re.sub(r"<!--.*?-->", "", text, flags=re.S)
    out = []
    for tag in re.findall(r"<Package(?:Reference|Version)\b[^>]*>", text):
        n = re.search(r'\bInclude="([^"]+)"', tag)
        v = re.search(r'\bVersion="\[?([\w.\-]+)', tag)
        if n and v:
            out.append(Dep("NuGet", n[1], v[1], file))
    return out


PARSERS = {
    "package-lock.json": _npm_lock, "npm-shrinkwrap.json": _npm_lock, "yarn.lock": _yarn_lock,
    "pnpm-lock.yaml": _pnpm_lock, "poetry.lock": _toml_packages("PyPI"), "uv.lock": _toml_packages("PyPI"),
    "Pipfile.lock": _pipfile_lock, "Cargo.lock": _toml_packages("crates.io"), "go.mod": _go_mod,
    "composer.lock": _composer, "Gemfile.lock": _gemfile, "pom.xml": _pom, "gradle.lockfile": _gradle_lock,
    "packages.lock.json": _nuget_lock, "Directory.Packages.props": _csproj,
}

# Manifest -> lockfiles that make its full dependency tree checkable.
NEEDS_LOCK = {
    "package.json": {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml"},
    "composer.json": {"composer.lock"}, "Gemfile": {"Gemfile.lock"}, "Cargo.toml": {"Cargo.lock"},
    "Pipfile": {"Pipfile.lock"}, "build.gradle": {"gradle.lockfile"}, "build.gradle.kts": {"gradle.lockfile"},
}


def parser_for(path: str):
    name = PurePosixPath(path).name
    if name in PARSERS:
        return PARSERS[name]
    if re.fullmatch(r"(.*[-_.])?requirements([-_.].*)?\.txt", name) or \
            re.search(r"(^|/)requirements/[^/]+\.txt$", path):
        return _requirements
    if name.endswith((".csproj", ".fsproj", ".vbproj")):
        return _csproj
    return None


def missing_lock(path: str, text: str, all_files: set) -> bool:
    p = PurePosixPath(path)
    wanted = NEEDS_LOCK.get(p.name)
    if not wanted or "node_modules" in p.parts:
        return False
    if p.name in ("package.json", "composer.json"):
        try:
            data = json.loads(text)
            if not any(data.get(k) for k in ("dependencies", "devDependencies", "require", "optionalDependencies")):
                return False
        except (ValueError, AttributeError):
            return True
    return not any(str(d / lock) in all_files for d in p.parents for lock in wanted)
