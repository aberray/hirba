<p align="center">
  <img src="docs/logo.jpg" alt="hirba logo: a chameleon in front of a shield" width="320">
</p>

# hirba

Finds vulnerable libraries, malicious packages and backdoor-like code in GitHub repositories. It has two jobs:

| Job | When it runs | What it does | Status (27 December 2026) |
|---|---|---|---|
| **Pull request check** | On every pull request | Fails the check if the change adds a new high or critical problem | Working, tested in `aberray/test-app` |
| **Organisation scan** | Every day at 04:17 UTC (07:17 Riyadh) | Scans every repository and ranks what to fix first | Working in `aberray`. Email alerts are on, Slack is off |

hirba only reads. It never changes, installs or runs what it scans. This repository is private by design, and other private repositories in the same organisation can still use it.

## Documentation

| Read this | To |
|---|---|
| [Pull request check](docs/pull-request-check.md) | Protect a repository |
| [Organisation scan](docs/organisation-scan.md) | Set up the daily scan, Slack and email |
| [Settings](docs/settings.md) | Ignore a finding, exclude files, change what blocks |
| [How it works](docs/how-it-works.md) | See what is checked, how it is ranked, and the limits |
| [Troubleshooting](docs/troubleshooting.md) | Fix a failing run |
| [Set up a new organisation](https://github.com/aberray/ushen/blob/main/docs/new-environment.md) | Install hirba, ushen and the repository template from start to end. The guide is in `ushen` |
| [Status and next steps](docs/status.md) | See what is done and what is left |

## Run it on your computer

You need git and Python 3.11 or newer. There is nothing else to install.

```sh
python3 -I run.py scan /path/to/repo                      # everything in one repository
python3 -I run.py scan /path/to/repo --base origin/main   # only what is new
python3 -I run.py scan /path/to/repo --inspect all        # also look inside every npm and PyPI package (slow)
python3 -I run.py scan /path/to/repo --offline            # code checks only, no lookups
GITHUB_TOKEN=... python3 -I run.py org your-org           # every repository in an organisation
```

Reports are written to `hirba-report/` as HTML, Markdown and JSON. Use `--out` to choose another folder.

| Exit code | Meaning |
|---|---|
| 0 | Nothing blocking. For `org`, the scan finished, even if it found problems |
| 1 | A blocking finding (`scan` only) |
| 2 | Wrong settings or command |
| 3 | The scan could not finish. This also fails the check, so an outage never counts as a pass |

## Change hirba

```sh
python3 -m unittest discover -s tests     # expect: 26 tests, OK
python3 -I run.py scan .                  # expect: 0 findings
```

- Add a test for every new rule, and run all tests before pushing.
- After changing a rule, try it on popular packages. False alarms that block merges get the tool switched off.
- Repositories use hirba at a fixed commit, so a change reaches them only when you [update that commit](docs/pull-request-check.md#update-hirba).
- Never put passwords, keys, tokens or webhook addresses in this repository. If one leaks, replace it.
