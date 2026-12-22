# Notes on the plugin contract

The contract is the package `kmipkit-plugin`
([decision 0004](decisions/0004-the-trait-is-the-contract.md)). It is
version 0.1, a draft: it may change until two plugins written against real
backends have met it. This page notes each change, and why. Once 0.1 is
closed, a change takes a decision record.

## The first version, against the design

The design of the server described the trait before any code. Writing it,
with the checker and the fake backend, changed these points.

### Every call about a key gives the identifier of its object

**Before:** `describe_key`, `destroy_key`, `export_key`, `set_state`,
`set_attributes`, `crypt` and `refresh_ref` received the reference
(`KeyRef`) and nothing else.

**Now:** they also receive the `ObjectId`.

**Why:** the software plugin keeps the key inside the reference, encrypted,
and ties the reference to its object, so that a reference copied onto
another object of the catalogue is of no use. To check that, it must be
told which object the server thinks it is using. Nothing in the old calls
said so. A backend that needs only the reference ignores the identifier.

### `open` returns the backend wrapped in `checked`

`checked` refuses, before the backend, what it did not declare, the
features it does not understand and the requests too large for it. The
design did not say who calls it. The plugin does, in `open`; the checker
looks at what `open` returns, as it is, so a plugin that forgets fails the
check of features. The server may wrap it again: it changes nothing.

### The settings of a plugin are a secret

`Config.settings` is a `Secret<String>`, not a `String`: the block may hold
a password or a PIN, and what may hold a secret is a `Secret`
(`CONTRIBUTING.md`).

### What an error promises

The design said that `Unavailable` promises the backend did nothing. The
server, to decide what to undo, needs the same of every error: **every
kind but `OutcomeUnknown` promises that nothing changed**. The
documentation of `ErrorKind` says so.

`NoSpace` is also the answer to a request larger than
`max_message_bytes`; the client receives *Server Limit Exceeded* either
way. An answer of the backend larger than its own limit is `Internal`.

A call that arrives after its deadline answers `Unavailable`, having done
nothing; a call the deadline cuts half way answers `OutcomeUnknown`.

### A destroyed key is gone, even if the backend erases it later

Once `destroy_key` succeeds, every other call about the key answers
`KeyNotFound`, also in a backend that answers `Destroyed::Scheduled`. The
exception is a backend that keeps the key inside the reference
(`Storage::InReference`): it has nothing to erase, and the checker does
not ask it for `KeyNotFound`.

### Small additions

- Each `#[non_exhaustive]` type has a constructor: code outside the
  package could not make one otherwise.
- `Context::remaining`, the time left until the deadline.
- `Capabilities::declares`, whether an optional call is declared.
- `ErrorKind::result_reason`, the KMIP result reason a client receives.
- `RequestId` is written as 32 hexadecimal digits.
- The package re-exports `kmipkit`, so that a plugin uses the same version
  of its types as the contract.
- `Debug` shows the length of a `KeyRef`, a `StreamRef` and a `Cursor`,
  and of the data of a `Crypt`, never the bytes.

### The checker

The eleven checks are the ones of the design. Three do a little more:

- The first also checks that the capabilities do not contradict
  themselves, that `export_key` refuses a key made to stay, and that a
  change of the usage mask shows in `describe_key`.
- The third also follows `refresh_ref`: the old reference and the new one
  are both good.
- The sixth also encrypts long data in pieces, when the backend takes it.

## Not settled yet

What the two plugins to come should tell:

- Whether the facts of a creation and of `describe_key` can be compared
  whole, attributes kept by the backend included, against a real server.
- Whether a real KMIP server and a real HSM can write the identifier as a
  label, and what a backend with two keys under one label answers to
  `find_key`.
- Whether `Deactivate` means something to a backend other than a date.
- Whether `Support` says enough: it does not name modes, so the checker
  tries the ones it knows.
