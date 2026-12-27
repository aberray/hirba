# Status and next steps

Updated 27 December 2026. Tick items off as you go.

## Decisions

- Testing happens in `aberray` first, then `CNTXT-Delivery`.
- `hirba` stays private.
- High and critical findings block a pull request.
- Slack gets a report every Monday. Email goes out only for new "fix now" findings.
- Nobody turns on sending without the owner's clear yes.

## Pull request check

- [x] Private repositories in `aberray` can use `hirba`
- [x] Tested in `aberray/test-app`: the clean change passed and three bad changes failed
- [ ] `security-check` is a required check, so a red result stops the merge

## Organisation scan

- [ ] `.github`, `.hirba.toml` and `.gitignore` are on GitHub
- [ ] The **Tests** run is green
- [ ] The GitHub App is created and installed, and its ID and key are added ([steps](organisation-scan.md#set-it-up))
- [ ] The first scan lists every active private repository
- [ ] A planted bad package on the `main` branch of a second private repository, `test-old`, is under "Fix now"
- [ ] Email works: sent only to yourself, two scans give one email
- [ ] Slack works in a test channel

## Rollout to CNTXT-Delivery

- [ ] Create a private `CNTXT-Delivery/hirba`
- [ ] Replace `aberray` with `CNTXT-Delivery` in `.hirba.toml`, `examples/pr-check.yml` and these documents
- [ ] Create a new GitHub App, key and secrets. Do not reuse the test ones
- [ ] Add private package names to `internal_packages`
- [ ] Read the first report before turning on email
- [ ] Add the pull request check to one repository, then the rest
