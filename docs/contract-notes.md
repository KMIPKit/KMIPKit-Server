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

## The spike bridge, against two real servers

`spikes/spike-bridge` is a throwaway plugin that keeps its keys in another
KMIP server, with the client of `kmipkit`. It was written to try the
contract before it is closed. It passes the eleven checks against
**Cosmian KMS 5.30.0** (in continuous integration) and against **Utimaco
ESKM 8.54.9** (by hand), with the label as a *Name* and as a vendor
attribute. Its tests in `tests/server.rs` also look at what the checker
cannot see. This is what changed, and what was learnt.

### `find_key` answers every key that has the label

**Before:** `find_key` answered one key, or none.

**Now:** it answers a list: every key that has the label, never the first.
A destroyed key is not in it.

**Why:** a label is not unique in a real server. Cosmian keeps two keys
with one *Name*. The ESKM refuses the second *Name*, but keeps two keys
with one vendor attribute. After an outcome nobody knows, the server must
see that there are two keys and not pick one by chance. The checker asks
for exactly one key after a repeated creation.

### A repeated creation is "look, then create"

`create_key` with labels answers `AlreadyExists` when a key has the label.
No KMIP operation looks and creates in one step, so the bridge does a
*Locate* and then a *Create*. The documentation of `create_key` now says
that the rule holds between two calls made one after the other, which is
how the server makes them. Two calls at the same time can make two keys;
`find_key` then shows both.

### A key is used while it is Active

**Before:** check 6 encrypted with a new key.

**Now:** when the backend keeps the state, the checker activates the key
first. The fake backend answers `WrongState` to `crypt` with a key that is
not Active.

**Why:** both servers refuse *Encrypt* with a Pre-Active key. The fake did
not, so it hid the rule from the checker.

### `checked` refuses an IV that AES cannot have

**Before:** each backend had to refuse an IV of the wrong length.

**Now:** `checked` answers `BadParameters` when the parameters name AES in
CBC, CFB or OFB and the IV is not 16 bytes. The call does not reach the
backend.

**Why:** the ESKM encrypts with AES-CBC and an IV of 3 bytes: it fills the
IV with zeros. Check 6 asks for a refusal. The length does not depend on
the plugin, so the rule is written once. When the parameters do not name
the algorithm, only the server knows it, from the key: the server must
check then.

### Small clarifications

- `Crypt::iv`: with none, a backend that encrypts chooses the IV and gives
  it in `Crypted::iv`. Both servers do so when the request asks for a
  *Random IV*, so the bridge asks. The interoperability report of KMIPKit
  says that the ESKM refuses to encrypt with no IV otherwise.
- `KeyFacts::kept`: a backend may give more than it keeps, and some of it
  moves with every change of the key. Two answers are equal only if
  nothing was done to the key between them.

### What a real server answers

| | Cosmian KMS 5.30.0 | Utimaco ESKM 8.54.9 |
|---|---|---|
| The checker | 11 of 11 | 11 of 11 |
| The label as a *Name* | Kept. Two keys may have it | Kept. A second key with it is refused, as *Invalid Field* |
| The label as a vendor attribute | Kept, but *Locate* ignores it: the bridge reads each key | Kept, and *Locate* finds it. Two keys may have it |
| What moves in the attributes by itself, in two seconds | Nothing | Nothing |
| What an activation moves | *Activation Date*, *State* | The same, and *Last Change Date* |
| What an encryption moves | Nothing | Nothing |
| The digest of a key that never leaves | SHA-256 of the raw key | The same |
| Deactivate, sent as *Revoke* with the reason *Unspecified* | Deactivated | Deactivated |
| *Activate* of a deactivated key | *Wrong Key Lifecycle State* | The same |
| Encrypting with no IV and *Random IV* asked | The answer brings an IV of 12 bytes | The same |
| AES-CBC with an IV of 3 bytes | Refused, as *Invalid Field* | Encrypted: the IV is filled with zeros |

### Errors, with the connection cut on purpose

The tests put a proxy between the bridge and the server and cut at chosen
moments. The answers were the same with both servers:

| The cut | The answer | What really happened |
|---|---|---|
| Nobody listens, or the cut comes before the TLS handshake | `Unavailable` | Nothing |
| A read (*Locate*, *Get Attributes*) is lost | `Unavailable` | Nothing |
| The *Create* is lost on its way | `OutcomeUnknown` | No key |
| The answer to the *Create* never comes, deadline of 3 seconds | `OutcomeUnknown`, at the deadline | The key is there: `find_key` finds it, and the repeat answers `AlreadyExists` |
| The *Create* arrives after the bridge gave up | `OutcomeUnknown` | No key at once; the key appears later |
| The *Activate* is lost, or its answer | `OutcomeUnknown` | Pre-Active, or Active |
| The answer to the *Destroy* is lost | `OutcomeUnknown` | Destroyed; the repeat is not an error |

The promise holds: no kind but `OutcomeUnknown` was answered after a
change. The bridge cannot tell a request that left from one that arrived,
so every change that was sent and not answered is `OutcomeUnknown`.

### Different from the design

- **No Client Correlation Value.** The design asks the bridge to send the
  request identifier to the other server. `kmipkit` 1.1.0 has no way to
  set it. It must be added in KMIPKit (decision 0006), not here.
- **KMIP 2.0 and 2.1 only.** In KMIP 3.0 *Revoke* always means compromise
  and *Deactivate* is an operation. The spike does not write that path.
- **One certificate.** The tenant of a call is not used.
- **The reference is the *Unique Identifier*.** `refresh_ref` is not
  needed.
- **Three exchanges to create.** *Locate*, *Create*, *Get Attributes*. A
  failure after the *Create* is `OutcomeUnknown`, and the key may be
  there.
- **One attribute the client cannot read must not hide the key.** The
  test server of KMIPKit gives one, and with the default of the client
  every creation failed, after the *Create*. The bridge keeps what it
  cannot read and reads the rest.
- **A destroyed key is hidden.** KMIP keeps the record of a destroyed
  object, in the state Destroyed. The contract says `KeyNotFound`, so the
  bridge answers that for such a record.
- **Listing has no firm place.** The cursor is a number of keys to skip.
  A key destroyed during a listing moves the rest. The listing costs one
  *Get Attributes* for each key.
- **What protects the key is not known.** A bridge cannot say whether the
  other server keeps the key in hardware, so its protection mask is
  empty.
- **Opening a connection is not under the deadline.** A setting bounds
  it. The deadline bounds each exchange.
- **A reason is not enough to choose a kind.** Cosmian refuses a wrong IV
  with *Invalid Field*, and the ESKM refuses a repeated *Name* with the
  same reason. The bridge reads *Invalid Field* as `BadParameters` only
  in `crypt`.

## Not settled yet

Answered by the bridge:

- The facts of a creation and of `describe_key` can be compared whole
  against both servers. Nothing moves by itself. *Last Change Date* moves
  with a change, so the comparison is good only with no change between.
- A real KMIP server writes the identifier as a label, and may keep two
  keys under one: `find_key` answers all.
- `Deactivate` has no operation in KMIP 2: it is a *Revoke* with a reason
  that is not compromise. For a KMIP backend, `Deactivate` and a `Revoke`
  that is not compromise are the same step.

Still open:

- Whether a real HSM can write the identifier as a label. The PKCS#11
  plugin will tell.
- Whether `Support` says enough: it does not name modes, so the checker
  tries the ones it knows.
- An empty answer of `find_key` right after `OutcomeUnknown` is not final:
  the request may still arrive. The server must look again later. The
  contract does not say how long.
- Another client of the other server can write our label on its key. The
  bridge cannot tell that key from ours.
- A use that is lost after a cut may count against the usage limits of the
  key in the other server.
- No kind of error says that the settings are wrong. `open` answers
  `Internal`.
- When the other server keeps the label unique, two creations at the same
  time end in a refusal the bridge cannot name: it answers `Internal`.
