# Status and next steps

Updated 27 December 2026. Tick items off as you go.

## Decisions

- Testing happens in `aberray` first, then `CNTXT-Delivery`.
- `hirba` stays private.
- High and critical findings block a pull request.
- Slack gets a report every Monday. Email goes out every day while there are "fix now" findings. Those reported before are highlighted, with the date of the first report.
- Nobody turns on sending without the owner's clear yes.

## Pull request check

- [x] Private repositories in `aberray` can use `hirba`
- [x] Tested in `aberray/test-app`: the clean change passed and three bad changes failed
- [ ] `security-check` is a required check, so a red result stops the merge

- [x] `repo-template` includes the check, for new repositories
- [ ] The organisation ruleset "Require hirba security check" is turned on. It is created but off. Once on, nobody can push straight to `main` in a private repository

## Organisation scan

- [x] `.github`, `.hirba.toml` and `.gitignore` are on GitHub
- [x] The **Tests** run is green
- [x] The GitHub App is created and installed, and its ID and key are added ([steps](organisation-scan.md#set-it-up))
- [x] The first scan lists every active private repository
- [x] A planted problem on the `main` branch of a second private repository, `test-old`, was under "Fix now"
- [x] Email works
- [ ] Slack works in a test channel

## Rollout to CNTXT-Delivery

Follow [Set up a new organisation](https://github.com/aberray/ushen/blob/main/docs/new-environment.md), which covers hirba, ushen, their GitHub Apps and the template.

- [ ] Create a private `CNTXT-Delivery/hirba`
- [ ] Replace `aberray` with `CNTXT-Delivery` in `.hirba.toml`, `examples/pr-check.yml` and these documents
- [ ] Create a new GitHub App, key and secrets. Do not reuse the test ones
- [ ] Add private package names to `internal_packages`
- [ ] Read the first report before turning on email
- [ ] Add the pull request check to one repository, then the rest
