# 0009. Contract 0.1 is closed

**Status:** Accepted · 2026-12-22. [0032](0032-contract-0-2.md) makes version 0.2
by its rules.

## Context

The plugin contract was written before any backend
([0004](0004-the-trait-is-the-contract.md)). It stayed a draft until two
plugins written against real backends had met it. They have:

- the spike bridge, against Cosmian KMS 5.30.0 and Utimaco ESKM 8.54.9;
- the PKCS#11 spike, against SoftHSM 2.6.1.

Each changed the contract, and [`contract-notes.md`](../contract-notes.md)
says how. With those changes the same checker passes on three backends:
the fake one, Cosmian KMS and SoftHSM.

## Decision

1. **Contract 0.1 is what the package `kmipkit-plugin` says today.**
   [`docs/contract.md`](../contract.md) describes it.
2. **A change to it takes a decision record**, like this one. The record
   says what changes, which backend showed the need, and what a plugin
   written for the version before must do.
3. **A change comes whole**: the trait or its types, `checked` if the rule
   does not depend on the plugin, the checker, the fake backend,
   `docs/contract.md`, and the version of the contract if a plugin can
   tell the difference.
4. What only adds (an optional call, a field of a `#[non_exhaustive]`
   type, a kind of error) raises the minor number. What can break a plugin
   raises the major number, or, while it is 0, says so in its record.

## What was decided on closing

- **`BadSettings` was added**, as the last change of the draft: every
  plugin has settings, and an administrator must be told to change them.
- **`Support` names no mode of operation.** A plugin that lacks a mode
  answers `UnsupportedParameters`, and that is the last word. Neither
  backend had to lie for lack of it.
- **How long the server looks for a key after an outcome nobody knows is
  not part of the contract.** It is the journal's. The contract says that
  an empty answer of `find_key` is not final.

## Consequences

- The plugin of software, the bridge and the PKCS#11 plugin of the project
  are written against 0.1 as it is.
- The two spikes stay until those plugins replace them. They are not
  plugins to use.
- What 0.1 leaves open is listed in `docs/contract.md`: signing and
  wrapping, wrapped material, key pairs in use.
