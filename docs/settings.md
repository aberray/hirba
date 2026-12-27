# Settings

Settings are optional. Put them in a file called `.hirba.toml` at the top level of a repository. See [`examples/config.toml`](../examples/config.toml) for a complete example.

On a pull request, only the version already on the base branch counts.

| Setting | Use |
|---|---|
| `fail_on` | Lowest severity that blocks: `critical`, `high`, `medium` or `low`. Default: `high` |
| `internal_packages` | Names of your private packages, such as `["@your-org/*"]`. They are never sent to public databases |
| `trusted_registries` | Your own package registries, so downloads from them are not reported |
| `trusted_action_owners` | GitHub organisations whose actions you trust. Unpinned actions from them are reported as low instead of medium |
| `exclude_paths` | Files and folders to skip, such as `["docs/samples/"]`. Wildcards do not work here |
| `[[ignore]]` | Findings to hide, see below |

An unknown setting or a wrong value stops the scan with exit code 2.

## Ignore a finding

```toml
[[ignore]]
id = "CVE-2020-28500"
reason = "We never pass user input to this function"
package = "lodash"
expires = 2027-06-30
```

| Field | Required | Meaning |
|---|---|---|
| `id` | Yes | A CVE or other advisory number, a rule name, or the ID shown in the report |
| `reason` | Yes | Why it is safe to ignore |
| `package` | No | Only for this package |
| `path` | No | Only for these files. Wildcards work here |
| `expires` | No | Last day it is ignored. After that it is reported again |

Prefer the ID from the report, because a rule name hides every match of that rule. Ignored findings are still listed in `report.json`.

## Organisation-wide settings

In the organisation scan, these settings from `hirba`'s own `.hirba.toml` are added to every repository's settings: `internal_packages`, `trusted_registries`, `trusted_action_owners` and `[[ignore]]`.

`exclude_paths` is not shared, so each repository sets its own. `fail_on` only affects the pull request check and `scan`. The pull request check uses only the settings of the repository it runs in.
