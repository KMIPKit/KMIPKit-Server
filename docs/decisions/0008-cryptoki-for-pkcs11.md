# 0008. `cryptoki` to speak PKCS#11

**Status:** Accepted · 2026-12-22

## Context

A plugin for an HSM speaks PKCS#11: a C interface, in a library the vendor
of the device gives. The library is loaded when the server runs, and
called through pointers to its functions. In Rust that is `unsafe` code,
and this workspace forbids `unsafe` (`CONTRIBUTING.md`).

The first plugin that needs it is the throwaway one,
`spikes/spike-softhsm`. The PKCS#11 plugin of the project will need the
same.

## Decision

1. **PKCS#11 is spoken through the crate
   [`cryptoki`](https://crates.io/crates/cryptoki)**, version 0.12. No
   code of this repository loads a library or calls C.
2. **What it is.** A wrapper of the PKCS#11 interface in Rust types:
   sessions, objects, attributes, mechanisms. Licence: Apache-2.0. It is
   written by the contributors to the Parsec project, in
   <https://github.com/parallaxsecond/rust-cryptoki>. Its last release,
   0.12.1, is of September 2026. It asks for Rust 1.77; the workspace asks
   for more.
3. **What comes with it.** `cryptoki-sys` (the bindings, generated
   beforehand: no C compiler and no `bindgen` in the build; Apache-2.0),
   `libloading` (loads the library; ISC), `secrecy` (holds the PIN, erased
   when dropped; Apache-2.0 or MIT) and crates the workspace already had.
4. **ISC is allowed for `libloading` only**, as an exception in
   `deny.toml`. It is a permissive licence, as MIT is; the list of allowed
   licences does not change.
5. **What of it is unsafe.** All the `unsafe` is inside `cryptoki` and
   `cryptoki-sys`: loading the library, and every call into it. The crate
   cannot make the library safe. A PKCS#11 library is C code of a third
   party, loaded into the process: if it crashes, the process crashes; if
   a call never returns, nothing can cut it. The crate marks a session as
   usable by one thread at a time, which is the rule of PKCS#11.
6. **`openssl` is used directly** by the same plugin, for one thing: the
   SHA-256 of the library it loads, which the contract asks for
   (`Capabilities::loaded`). It was already in the build, through
   `kmipkit`. Apache-2.0.

## What was looked at and left

- The crate `pkcs11`: its last release is of 2020.
- Bindings of our own: `unsafe` code in this repository, to write and to
  review.

## Consequences

- `cryptoki` does not finalize the library when its context is dropped:
  the plugin does, so that `open` can be called again.
- Initializing a library that needs an argument of its own (NSS) takes an
  `unsafe` function of the crate. The plugins here do not call it, so
  such a library cannot be used.
- The PKCS#11 plugin of the project decides again whether the library
  lives in the process of the server or in one of its own. This record
  does not decide it.
