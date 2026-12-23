# 0029. The messages of gRPC

**Status:** Accepted · 2026-12-23

## Context

A plugin can run in a process of its own and speak gRPC with the server
over a local socket. Decision
[0004](0004-the-trait-is-the-contract.md) says what that form is: an
adapter of the trait, which adds no call, field, error or default, and in
which every type goes and comes back equal. This record is its first
piece: the messages, and their conversion to the types of the contract and
back. Nothing listens and nothing connects yet.

Contract 0.1 is closed ([0009](0009-contract-0-1-is-closed.md)) and this
piece does not change it.

## Decision

### 1. Where it lives

The package `contract/kmipkit-plugin-grpc`, Apache-2.0, with the contract
and its kit: a vendor needs it, and the server uses it from there.
`proto/plugin.proto` has the messages and the service, for any language.
The Rust types and the conversion are the library.

### 2. How each part of the contract is said

| In the contract | In the messages |
|---|---|
| A function of `Backend` | A call of the service `Plugin`, with a request and an answer of its own |
| `Plugin::info` | `Greet` |
| `Plugin::open` | `Open` |
| Dropping the backend, which closes it | `Close` |
| `Result<T, BackendError>` | One of two: the error or the answer. An answer with neither is an error of the message, never a success |
| `BackendError` | A message, not a status of gRPC. A status says that the channel failed, and then nobody knows what the plugin did |
| `Context::deadline`, an `Instant` | The time left, in nanoseconds. See point 3 |
| `Context<'_>` and `Crypt<'_>`, which borrow | Copied to the message. On the other side `OwnedContext` and `OwnedCrypt` hold them, and lend the types of the contract |
| Material, data, IV, additional data, tag, settings, references, stream references and cursors | The message `Secret`. See point 4 |
| An algorithm, a curve, a mask, a reason | Its KMIP number. One that is not known is kept, as `Enumerated` does |
| `Vec<Tag>` | KMIP numbers. One that is not known is an error: `Tag` has no place for it |
| `CryptographicParameters`, `Digest` | A field for each field |
| `Attribute` | The item in TTLV, with the version of KMIP it is written in. See point 5 |
| An enumeration of the contract | One in Protocol Buffers, whose 0 is "not sent". A value that is not known is an error |
| `Option<T>` | Absent, which is not the same as empty |

**Nothing is assumed.** Protocol Buffers reads a field that is not there as
a zero, an empty text or a `false`. Here every such field is `optional`,
so the reader sees that it is missing, and answers an error that names it.

### 3. A deadline is the time that is left

`Instant` is a clock of one process. The time of day is not a way out: it
can be changed. So the message says how long is left when it is written,
and the reader counts from when it reads it. The deadline of the plugin is
later than that of the server by what the message took, which on a local
socket is little. The side of the plugin reads a message as soon as it
arrives, and not after waiting its turn. The server cuts at its own
deadline all the same. The deadline of gRPC is for the channel, and is set
too.

### 4. Secrets

Every secret in these messages is one message, `Secret`, and its Rust code
is written by hand: the others are written by `prost`. It holds the
`Secret` of `kmipkit`, so `Debug` does not show it, it is erased when it is
dropped, and it is compared in constant time. What `prost` writes for bytes
would show them, would not erase them, and would make one more copy when it
reads them from a slice. References are in it too: one may be a wrapped
key.

What stays out of our hands:

- **The bytes of a whole message.** `encode_to_vec` gives a plain buffer:
  whoever calls it puts it in a `Secret`. The buffers of the library that
  sends and receives, and those of the kernel, are not erased by anybody.
  So the process has no core dumps and its memory does not go to swap,
  on both sides. That is for the pieces that start it.
- **References leave the `Secret`** when they become a `KeyRef`,
  a `StreamRef` or a `Cursor`: the types of the contract do not erase
  them. So do the IV and the tag of a `Crypted`.
- **Code made from the `.proto` in another language** has plain bytes.
  The `.proto` says which ones are secret and what to do with them.
- **What is not a `Secret` shows in `Debug`**: names, identifiers, the
  detail of an error. The contract already says that they have no secret.

The material travels in the clear. That is the design: a local socket in a
private folder, and never a network.

### 5. An attribute is TTLV

KMIP has more than a hundred attributes, and the specification says the
shape of each. To write them again as messages would be a second table to
keep, by hand, and it would be wrong one day. The catalogue already keeps
them as TTLV ([0018](0018-attributes-in-one-form-and-a-state-that-is-counted.md)),
and here it is the same: KMIP 2.1, or 3.0 for what 2.1 cannot say. The
message says which of the two, so that the reader does not guess. The side
that writes reads it back first. If it is not the same, it does not leave.

The parameters of `crypt` are the opposite case: a plugin that encrypts
reads them in every call, they are one structure, and a plugin in another
language should not need a reader of TTLV for them.

### 6. Versions

- **`Greet` is the first call of every connection.** Each side says every
  version it speaks. Each side calls `agree`, which gives the newest in
  both lists, or an error with the two lists. If there is none, no other
  call is made.
- **A version is in the list or it is not.** While the major number is 0,
  0.2 may break 0.1, so nothing is supposed of a version that is near.
- **`Greet` and its messages are for ever.** They are what two sides that
  do not know each other can read. The service has no version in its name,
  so that a greeting always finds it. If a contract has to break the other
  messages, they go to a package with its number.
- **What a newer side adds is ignored, unless it cannot be.** That is the
  rule of the contract: what cannot be ignored has the name of a `Feature`,
  and travels in `Context::must`.

### 7. The numbers of the fields

The head of `proto/plugin.proto` has the rule, for who changes it. In
short: a number never changes nor is used again; what is added takes the
next one, and says since which version; 1, 2 and 3 of a request about a
key are the context, the identifier and the reference, and those numbers
are `reserved` in a request without them; in an answer 1 is the error and 2
the answer. A test looks at what can be looked at.

### 8. Sizes

The contract has two limits: `Capabilities::max_message_bytes`, which
counts data, and `KeyRef::MAX_BYTES`, 64 KiB. It has none for a text, for
an attribute, for a page of keys nor for the settings.

**The largest message is `max_message_bytes` and 4 MiB more**
(`largest_message`), and never more than 2 GiB less one byte, the limit of
Protocol Buffers. Before the capabilities are known, it is the 4 MiB. The
reasons for 4 MiB: it is what the libraries of gRPC take unless told
another size, and it holds a page of 63 references of the largest size. A
larger message is refused before it is read. A side that has one to send
does not send it: for a request the error is `NoSpace`, as `checked` says
of data that is too large.

A message takes more memory read than written. A page of empty keys is the
worst: 2 bytes each, and 184 in memory. So 4 MiB of them, which only a
broken plugin sends, take some 400 MB before they are refused.
**Not any more**: their entries are counted first
([0030](0030-a-plugin-in-another-process.md), point 7).

### 9. How the code is made

`src/generated/` is made from the `.proto` by `prost-build`, with `protox`
in the place of `protoc`: all Rust, from crates.io, and no program is
downloaded. It is committed. A test makes it again and fails if it is not
the same, so `cargo test`, and with it the continuous integration, says
when it is old. The same test writes it:

```bash
KMIPKIT_GENERATE=1 cargo test -p kmipkit-plugin-grpc --test generated
```

It is a test and not a build script so that a vendor who uses the package
builds none of the tools.

### 10. The dependencies

| Crate | Where | Why | Licence |
|---|---|---|---|
| [`prost`](https://crates.io/crates/prost) 0.14 | The library | Writes and reads the messages. It is the one `tonic` uses, the gRPC library the next pieces look at | Apache-2.0 |
| [`prost-build`](https://crates.io/crates/prost-build) 0.14 | One test | Makes the Rust code | Apache-2.0 |
| [`protox`](https://crates.io/crates/protox) 0.10, without its default features | The tests | Reads the `.proto`, in the place of `protoc`. With it come the descriptors the tests look at | MIT or Apache-2.0 |

With `prost` come `prost-derive`, `anyhow`, `itertools` and `either`. The
others bring some thirty crates that only the tests build. Each can be used
under a licence of `deny.toml`, which does not change.

`Secret` uses the module `prost::encoding`, which is public and left out of
its documentation: it is what the generated code itself calls. So `prost`
stays at 0.14 until somebody looks at that file again.

**No gRPC library yet.** The `.proto` has the service, and nothing uses it.
The library comes with the first code that listens, and with its own
decision.

## What was looked at and left

- **`protoc`**: a program to download, or to ask of everybody who builds.
- **A build script**: every vendor would build the thirty crates, to make
  the same file.
- **The error as a status of gRPC**: its codes are not our kinds, and its
  text travels in a header, with a size limit of its own.
- **Pages and long data as streams of gRPC**: the contract has pages and
  pieces already. A stream would add a way to be cut half way.
- **Bytes written by `prost`, with a `Drop` and a `Debug` of ours on each
  message**: a dozen places to forget one, and the extra copy stays.

## Consequences

- **The checker passes through the messages.** A test puts the fake plugin
  behind them, every call and every answer as bytes, and the eleven checks
  pass; with each defect the fake can have, the same checks fail.
- **Another test takes away each field of each message**, one at a time,
  and what is read must not be the same. A field that is not converted, or
  that is read as a default, fails it.
- **A change of the contract changes the messages.** A test fails when the
  version of the contract is not 0.1. The types of the contract are
  `#[non_exhaustive]`, so the compiler does not say that a field is new.
- **`WireError` is a defect of a side, not an answer.** The contract has no
  kind for it. An answer that cannot be written or read says nothing of
  what the backend did: after a call that changes something it is
  `OutcomeUnknown`.
- **A page of keys may not fit.** The contract lets a page have fewer keys
  than `limit`: the side of the plugin asks its backend for a shorter one.
- A plugin in Rust that uses these messages builds `kmipkit`, and OpenSSL
  with it, as with the contract.
