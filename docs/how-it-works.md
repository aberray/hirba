# How it works

hirba reads files as text. It never installs or runs what it scans.

## What it checks

| Check | How |
|---|---|
| Known vulnerabilities | Compares lockfiles with [OSV](https://osv.dev) |
| Known malicious packages | Malware records in OSV |
| Unknown malicious packages | Downloads npm and PyPI packages added by a pull request and searches their code |
| Backdoors in your code | Remote shells, web shells, hidden or downloaded code that gets run, secret theft, crypto miners, risky install scripts, invisible characters, fixed passwords |
| GitHub Actions | Unpinned actions, contributor code that can reach secrets, script injection |
| Gaps | Missing or unreadable lockfiles, dependencies without an exact version, files too large to check |

### Supported dependency files

| Language | Files |
|---|---|
| JavaScript | `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml` |
| Python | `requirements*.txt`, `poetry.lock`, `uv.lock`, `Pipfile.lock` |
| Go | `go.mod` |
| Java | `pom.xml`, `gradle.lockfile` |
| .NET | `packages.lock.json`, `.csproj`, `.fsproj`, `.vbproj`, `Directory.Packages.props` |
| Ruby, PHP, Rust | `Gemfile.lock`, `composer.lock`, `Cargo.lock` |

## How findings are ranked

**Severity** is how bad a problem is if someone uses it. It decides what blocks a pull request. **Urgency** is how soon to act:

| Urgency | When |
|---|---|
| Fix now | Malicious package, critical backdoor match, flaw on CISA's exploited list, or high or critical flaw with at least a 50% chance of attack (EPSS) |
| Fix this week | Other critical findings, high-severity findings that are not library flaws, or high-severity flaws with at least a 10% chance |
| Fix this month | Other high-severity flaws, or medium-severity flaws with at least a 10% chance |
| Backlog | The rest |

Flaws in development-only npm, Pipenv and Composer packages drop one step, unless they rank as "fix now".

## What leaves your systems

| Sent to | What |
|---|---|
| OSV | Package names and versions |
| npm and PyPI | Names and versions of the packages it looks inside |
| FIRST (EPSS) | CVE numbers |

Your code is not sent anywhere. List private packages under `internal_packages` so that their names are not sent either.

## Limits

- The code rules find known patterns, and a careful attacker can avoid them. A clean result is not proof of safety, so keep code review.
- A code match can be a false alarm. Check it before you accuse anyone.
- For `pom.xml` and .NET project files, only the listed dependencies are checked, not what they pull in.
- A package that cannot be downloaded for inspection is reported as medium, which does not block by default.
- Git history, submodules and other branches are not scanned.
- Public repositories cannot use the pull request check while `hirba` is private.

## Where things are in the code

| File | What it does |
|---|---|
| `action.yml` | The pull request check, as a GitHub action |
| `.github/workflows/org-scan.yml` | Daily scan and messages |
| `.github/workflows/test.yml` | Runs hirba's own tests |
| `run.py` | Starts hirba |
| `scanner/cli.py` | Commands and sending |
| `scanner/core.py` | Scans one repository, compares with the base branch |
| `scanner/org.py` | Lists and clones the organisation's repositories |
| `scanner/deps.py` | Reads lockfiles |
| `scanner/intel.py` | Looks up vulnerabilities (OSV, CISA, EPSS) |
| `scanner/packages.py` | Looks inside npm and PyPI packages |
| `scanner/rules.py` | Backdoor and workflow rules |
| `scanner/model.py` | Findings, settings and ranking |
| `scanner/history.py` | Remembers when each finding was first reported |
| `scanner/report.py` | HTML, Markdown, JSON, Slack and email text |
