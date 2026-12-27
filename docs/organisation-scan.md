# Organisation scan

Scans every repository in the organisation that owns `hirba`, and ranks what to fix first. In `aberray/hirba` it scans `aberray`.

> **Status (27 December 2026):** running every day in `aberray`, with the GitHub App `aberray-hirba-scan`. The first full scan covered 4 of 4 repositories and found nothing. Email alerts are on and tested, Slack is off. The setup steps below are for another organisation, such as `CNTXT-Delivery`.

## Schedule

| When (UTC) | Riyadh | What happens |
|---|---|---|
| Every day, 04:17 | 07:17 | Scan, plus an email while there are "fix now" findings, new or still open |
| Mondays, 04:17 | 07:17 | The same, plus the Slack report |

You can also start it by hand: **Actions > Organisation scan > Run workflow**. GitHub sometimes starts scheduled runs late. To change the time, edit both `cron` lines in `org-scan.yml` and the matching `github.event.schedule` value in the Slack step.

Slack and email are off until you turn them on.

## Set it up

You need to be an organisation owner.

### 1. Create a GitHub App

The app lets the scan read private repositories.

1. In the organisation's **Settings > Developer settings > GitHub Apps**, choose **New GitHub App**. Any name and homepage address will do.
2. Turn off **Active** under Webhook.
3. Under repository permissions, set **Contents** to read-only. Metadata then becomes read-only too. Leave everything else at no access.
4. Allow installation only on this account, and create the app.
5. Note the **App ID** and generate a private key.
6. Install the app on **all repositories**. The scan cannot see a private repository without it.

### 2. Give the key to hirba

In the `hirba` repository, under **Settings > Secrets and variables > Actions**, add:

| Type | Name | Value |
|---|---|---|
| Variable | `SCANNER_APP_ID` | The App ID |
| Secret | `SCANNER_APP_PRIVATE_KEY` | The whole contents of the key file |

Then delete the downloaded key file.

### 3. Run it

1. Start **Organisation scan** by hand.
2. When it finishes, download **security-report** from the run and open `report.html`.
3. Check that every active private repository is listed.

Findings do not make this run fail. Red means the scan could not finish or a message could not be sent.

### 4. Turn on messages

Read the first report before turning on email, because the first email lists every existing "fix now" finding.

| Message | Variables | Secrets |
|---|---|---|
| Slack, on Mondays | `SEND_SLACK` = `true` | `SLACK_WEBHOOK_URL` |
| Email, every day while there are "fix now" findings | `SEND_EMAIL` = `true`, `SMTP_HOST`, `SMTP_PORT` (587 or 465), `EMAIL_FROM`, `EMAIL_TO` (separate addresses with commas) | `SMTP_USER`, `SMTP_PASSWORD` |

The email stops when every "fix now" finding is fixed or [ignored](settings.md#ignore-a-finding). To test Slack on another day, tick **Also post the weekly report to Slack** when you start the scan.

To see a message without sending it, run this on a downloaded report:

```sh
python3 -I run.py notify report.json --channel email     # or --channel slack
```

## New and still open findings

hirba remembers when it first reported each finding, and shows it in the report, the email and the Slack message:

| Label | Meaning |
|---|---|
| **New** | Reported for the first time |
| **Still open**, highlighted | It was in the last scan too, and is still in the same place |
| **Back again**, highlighted | It was gone, and has returned in the same place |

Still open and returned findings keep the date they were first reported. "The same place" means the same problem in the same file, even if the line has moved. A finding that stays away for a year is forgotten.

The dates are kept in the GitHub Actions cache of this repository. If the scan does not run for a week, GitHub may delete the cache, and the dates start again.

## What is scanned

- The default branch of every repository the app can see, including forks.
- Archived and disabled repositories are skipped. The report says how many repositories were scanned.
- Published packages are checked against known vulnerabilities and malware, but not opened. Only the pull request check and `--inspect all` look inside them.
- Each repository's own `.hirba.toml` applies, together with [some organisation-wide settings](settings.md#organisation-wide-settings).

## Keep in mind

- Anyone who can read the `hirba` repository can download the reports, so limit who has access. Reports are kept for 30 days.
- Scans of a private repository use your GitHub Actions minutes.
- The app's token lasts one hour. If the scan needs longer, split it with `--include` and `--exclude`, for example `python3 -I run.py org "$ORG" --include 'web-*'`.
- The workflow's `app-id` setting still works but is deprecated. GitHub's replacement is `client-id`.
