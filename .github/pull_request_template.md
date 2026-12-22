<!--
The title becomes the first line of the commit: what the change does, in a
short plain sentence. A vulnerability is never reported here: see
SECURITY.md.

Code from outside the project cannot be merged yet, in any folder: there
is no contributor agreement (CONTRIBUTING.md). A pull request from outside
is read and answered, and stays unmerged. Reports of bugs and ideas are
welcome as issues.
-->

## What and why

## Checklist

<!-- Tick what applies; strike out (~~like this~~) what does not, and say why. -->

- [ ] **Tests.** What changed is tested; the local checks pass (CONTRIBUTING.md, "Local checks").
- [ ] **Licences.** A new package states the licence of its folder; nothing in `contract/` depends on a package outside it (`cargo xtask check`).
- [ ] **Documentation.** What this makes false is corrected; a setting has its row in `docs/configuration.md`; a decision, or a new dependency, has its record in `docs/decisions/`.
- [ ] **Changelog.** A line under *Unreleased* in `CHANGELOG.md`.
- [ ] **No hand-written KMIP numbers**, no `unsafe`, and an `INTEROP` note on what is written for one server or device.
- [ ] **Signed off.** Every commit has `Signed-off-by:` (`git commit -s`).
