# 0004. The trait is the contract

**Status:** Accepted · 2026-12-22

## Context

A plugin can reach the server in three forms: Rust code compiled in, a
process of its own that speaks gRPC over a local socket, and, later, a C
library. If each form had its own definition (a trait, a `.proto` file, a
header), the three would drift apart, and a plugin that works in one form
would fail in another.

## Decision

- **The contract is one Rust trait and its types, in the package
  `kmipkit-plugin`.** The core knows that trait and nothing else. There is
  no other definition.
- It is synchronous. Its types are written by hand, and use those of
  `kmipkit` for everything that is KMIP (algorithms, masks, attributes), so
  that no protocol number is written by hand.
- The package is Apache-2.0, and depends on `kmipkit` (Apache-2.0 too) and
  on nothing of the core
  ([0002](0002-licences-the-apache-boundary-and-outside-contributions.md)).
- **gRPC and the C library are adapters of the trait**: code that
  implements it and passes each call somewhere else. An adapter adds no
  call, field, error or default of its own, repeats no call that changes
  something, remembers no result, and never crosses a network. Each has a
  test in which every type of the trait goes through it and comes back
  equal.
- **The checker is written against the trait**, so the same plugin passes
  the same tests in the three forms.
- **The core decides first.** The plugin may say no; it never says yes on
  its own.

## Consequences

- Who writes a plugin in Rust compiles `kmipkit` too, and with it OpenSSL.
  If that weighs, the tables of KMIP can be split into a small package
  later. Not today.
- The messages of gRPC are written from the trait, not the other way
  round: a change of the contract starts in Rust.
- A form of plugin cannot offer something the others lack, apart from what
  the channel itself gives: a separate process has a real deadline and its
  own memory.
