# Pull request check

Scans every pull request and fails if the change adds a new problem of high severity or above. Problems already on the base branch do not block.

## Add it to a repository

The repository must be **private** and in the same organisation as `hirba`.

1. **Allow access, once per organisation.** In `hirba`, open **Settings > Actions > General > Access** and choose **Accessible from repositories in the organization**. This is already on in `aberray`.
2. **Add the workflow.** Copy [`examples/pr-check.yml`](../examples/pr-check.yml) to `.github/workflows/security-check.yml` on the repository's main branch.
3. **Choose the hirba version.** Replace `COMMIT-SHA` with a full 40-character commit of `hirba`. To get the latest one, run `git rev-parse origin/main` in an up-to-date copy of `hirba`.
4. **Open a pull request** and check that **security-check** runs.
5. **Require the check.** In the repository's branch rules, make `security-check` a required status check.

Without step 5, the check turns red but people can still merge. On a free plan, GitHub may not enforce required checks for private repositories.

## Read the result

Open the failed check and choose **Summary**. Each finding shows how soon to act, its severity, the file and the fix. Blocking findings also appear beside the changed lines.

| Result | What to do |
|---|---|
| Green | No new high or critical problem was found. Still review the code |
| Red, with findings | Fix them and push again. For a false alarm, [ignore the finding](settings.md#ignore-a-finding) |
| Red, "Not verified" | A lookup failed. Run the check again |

A new ignore rule must be merged to the base branch before it counts. A pull request cannot excuse itself.

## What it looks at

- New known vulnerabilities and malicious packages in lockfiles.
- The contents of npm and PyPI packages that the pull request adds.
- Backdoor-like code, and risky GitHub Actions workflows.

See [How it works](how-it-works.md) for the full list.

## Update hirba

Each repository stays on the commit written in its workflow. To update, replace the commit after `aberray/hirba@` in `security-check.yml`, and merge that through a pull request.

## Protect the check itself

A pull request can edit its own workflow file, and so remove the check. Require a security review for `.github/` with a `CODEOWNERS` file, or enforce the workflow with organisation rulesets if your GitHub plan has them.

Never change the trigger to `pull_request_target`. It would expose secrets to the pull request.

## Options

| Input | Default | Use |
|---|---|---|
| `fail-on` | The repository's setting, otherwise `high` | Lowest severity that blocks: `critical`, `high`, `medium` or `low` |
| `path` | `.` | Folder to scan |
| `base` | The pull request's base commit | Commit to compare with |

```yaml
      - uses: aberray/hirba@COMMIT-SHA
        with:
          fail-on: critical
```
