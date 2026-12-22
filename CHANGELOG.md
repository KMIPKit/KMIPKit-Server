# Changelog

What changes for someone who runs the server or writes a plugin. Nothing is
released yet.

## Unreleased

- The repository: the workspace with its empty packages, the licences
  (AGPL-3.0-only; Apache-2.0 in `contract/`), the rules that keep them apart
  (`cargo xtask check`), the first seven decisions and the continuous
  integration.
- The contract of the plugins, version 0.1, a draft that may still change:
  the package `kmipkit-plugin` (the traits `Plugin` and `Backend`, their
  types, the errors with the KMIP result reason of each, and `checked`),
  the checker `kmipkit-plugin-check` (eleven checks and a report) and the
  fake backend `kmipkit-plugin-fake`, which passes it.
