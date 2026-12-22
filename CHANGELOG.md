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
- The spike bridge (`spikes/spike-bridge`): a throwaway plugin that keeps
  keys in another KMIP server, written to try the contract against a real
  backend, Cosmian KMS in continuous integration. It is not a plugin to
  use. It passes the checker against Cosmian KMS 5.30.0 and Utimaco ESKM
  8.54.9. What it changed in the contract: `find_key` answers every key
  that has the label, not one; the checker activates a key before it
  encrypts with it, and the fake backend uses a key only while it is
  Active; `checked` refuses an IV that AES cannot have in CBC, CFB or OFB.
  [`docs/contract-notes.md`](docs/contract-notes.md) has the reasons.
