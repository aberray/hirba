# hirba

Finds vulnerable libraries, malicious packages and backdoor-like code. It has two jobs:

- **Pull request check:** blocks a merge that adds a new problem.
- **Organisation scan:** checks every repository and ranks what to fix first.

It needs Python 3.11 or newer and git. It has no dependencies of its own. It reads code as text and never installs or runs what it scans.

## Try it

```sh
python3 -I run.py scan /path/to/repo                       # everything in one repository
python3 -I run.py scan /path/to/repo --base origin/main    # only what is new
python3 -I run.py scan /path/to/repo --inspect all         # also look inside every npm/PyPI package (slow)
GITHUB_TOKEN=... python3 -I run.py org your-org            # all repositories
```

Reports go to `hirba-report/` as HTML, Markdown and JSON.

Exit codes: 0 fine, 1 blocked, 2 wrong use, 3 could not finish. Code 3 also fails the check, so an outage never counts as a pass.

## What it checks

| Check | How |
|---|---|
| Known vulnerabilities | Lockfiles are compared with [OSV](https://osv.dev): npm, PyPI, Go, Maven, NuGet, RubyGems, Packagist, crates.io |
| Known malicious packages | Malware records in OSV |
| Unknown malicious packages | npm and PyPI packages added by a pull request are downloaded and their code is searched |
| Backdoors in your code | Remote shells, hidden code, web shells, secret theft, install scripts, invisible characters, fixed passwords |
| Build pipeline | Unpinned actions, contributor code that can reach secrets, script injection |

**Severity** is how bad a problem is if someone uses it. **Urgency** is how soon to act:

| Urgency | When |
|---|---|
| Fix now | Malicious package, critical backdoor match, flaw on CISA's exploited list, or high severity with at least a 50% chance of attack (EPSS) |
| Fix this week | Other critical findings, high-severity code findings, or high severity with at least a 10% chance |
| Fix this month | Other high-severity flaws, or medium severity with at least a 10% chance |
| Backlog | The rest |

Flaws in development-only npm, Pipenv and Composer packages drop one step, unless they are already being exploited.

## Deploy

The scan covers the organisation that owns the repository it runs from. In `CNTXT-Delivery/hirba` it scans `CNTXT-Delivery`. You need to be an organisation owner for step 2.

### 1. Create the repository

Create a **private** repository `CNTXT-Delivery/hirba` and push the contents of this folder to `main`, including the hidden `.github` folder. Anyone who can read this repository can download the reports, so limit who has access.

### 2. Give it read access to the organisation

1. In the organisation's **Settings > Developer settings > GitHub Apps**, choose **New GitHub App**.
2. Any name and homepage address will do. Turn off **Active** under Webhook.
3. Under repository permissions, set **Contents** to read-only. **Metadata** is then read-only too. Leave the rest at no access.
4. Allow installation only on this account, and create the app. Note its App ID and generate a private key.
5. Install the app on **all repositories**. A private repository that the app cannot see is missing from the report.
6. In the `hirba` repository, under **Settings > Secrets and variables > Actions**, add the variable `SCANNER_APP_ID` and the secret `SCANNER_APP_PRIVATE_KEY` (the whole key file). Then delete the downloaded key file.

### 3. Run the first scan

In the **Actions** tab, open **Organisation scan** and choose **Run workflow**. The report is attached to the finished run. Nothing is sent yet. After this it runs every day at 04:17 UTC.

### 4. Turn on messages

| Message | When | Variables | Secrets |
|---|---|---|---|
| Slack | Every Monday | `SEND_SLACK` = `true` | `SLACK_WEBHOOK_URL` |
| Email | Any day, only for new "fix now" findings | `SEND_EMAIL` = `true`, `SMTP_HOST`, `SMTP_PORT` (587 or 465), `EMAIL_FROM`, `EMAIL_TO` (separate addresses with commas) | `SMTP_USER`, `SMTP_PASSWORD` |

Look at the first report before you turn on email, because the first email lists every "fix now" finding that already exists. After that, each finding is emailed once.

To see a message without sending it: `python3 -I run.py notify report.json --channel email`. To test Slack on another day, tick **Also post the weekly report to Slack** when you run the workflow.

### 5. Check pull requests

1. In the `hirba` repository, under **Settings > Actions > General > Access**, make it accessible from repositories in the organisation. Only private repositories can use it this way.
2. Copy `examples/pr-check.yml` to `.github/workflows/security-check.yml` in one test repository. Fill in the commit SHA of `hirba`.
3. Open a pull request there and check the result.
4. In that repository's branch rules, make `security-check` a required status check. Without that rule it warns but does not block.
5. Repeat for the other repositories.

High and critical findings block. A pull request can edit its own workflow file, so require a security review for `.github/` with a CODEOWNERS file, or enforce the workflow from organisation rulesets if your GitHub plan has them.

The app's token lasts one hour. If the scan needs longer, split it with `--include` and `--exclude`.

## Settings

See `examples/config.toml`. Every ignore rule needs a reason and can expire.

## Limits

- Code rules find known patterns. A careful attacker can avoid them, so a clean result is not proof of safety. Keep code review.
- A code match can be a false alarm. Check it before you accuse anyone.
- Package contents are searched for npm and PyPI only, and only in pull requests unless you use `--inspect all`.
- A package that cannot be downloaded for inspection is reported as medium, which does not block by default.
- Dependencies without a lockfile or exact version are reported as not checked. For `pom.xml` and `.csproj`, only the listed dependencies are checked, not what they pull in.
- Only the default branch is scanned, not old branches, git history or submodules.
- Package names and versions are sent to OSV, npm and PyPI. CVE numbers are sent to FIRST. Your code is not sent anywhere. List private packages under `internal_packages`.

## Tests

`python3 -m unittest discover -s tests`
