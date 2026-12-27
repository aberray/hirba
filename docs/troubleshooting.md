# Troubleshooting

## Pull request check

| What you see | Likely cause |
|---|---|
| `hirba` cannot be found | [Access](pull-request-check.md#add-it-to-a-repository) is off, the name or commit is wrong, or the repository is public |
| No check on the pull request | `security-check.yml` is not in `.github/workflows/` |
| `base ... is not in this checkout` | `fetch-depth: 0` is missing from the workflow |
| Red, but the merge button works | The check is not required, or your GitHub plan does not enforce it |
| A finding is still there after ignoring it | The new `.hirba.toml` is not on the base branch yet |

## Organisation scan

| What you see | Likely cause |
|---|---|
| No runs in the Actions tab | `.github` is missing, is not at the top level, or is not on `main` |
| The token step fails | Wrong App ID, incomplete key, or the app is not installed |
| `HTTP 404` when listing repositories | The owner is a personal account, not an organisation |
| A private repository is missing | The app is not installed on it, or the repository is archived |
| "Incomplete" in the report | Some repositories could not be cloned or looked up. Run it again |
| Every finding is "New" again | The history was lost, for example because the scan did not run for a week |
| `not set: ...` in the email step | One of the email variables is missing |

## Pushing

| What you see | What to do |
|---|---|
| GitHub rejects the push and mentions `workflow` scope | Your sign-in cannot change workflow files. With the GitHub command line, run `gh auth refresh -s workflow` |
| `.github` or `.hirba.toml` is missing on GitHub | They are hidden files, which are easy to miss when copying or uploading. In Finder, press Command+Shift+. to show them, and push with git |

See the [exit codes](../README.md#run-it-on-your-computer) for what a failed command means.
