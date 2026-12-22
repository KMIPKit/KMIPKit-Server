# 0007. One server, one plugin

**Status:** Accepted · 2026-12-22

## Context

A first design let one server hold several plugins: rules to choose a
backend for each new key, a column in the catalogue that said where each
key lived, *Locate* across backends, operations between keys of two
backends, moving keys from one to another, and "one backend down, the
others go on". Each of those is a place where two backends can disagree,
and nearly every user has one backend.

## Decision

- **A server has one plugin.** It opens it once, when it starts; if that
  fails, the server does not start, and says why.
- The configuration has one `plugin` block: which plugin, and its
  settings. No list of backends, no rules.
- **The catalogue belongs to that plugin.** A row says which plugin it was
  created with; with another plugin the server does not start, because the
  references in the catalogue would mean nothing to it.
- *Locate* searches the catalogue, and everything in it is of this
  backend. A key made from another (*Re-key*, derivation) is born in the
  same backend. *Query* says what this plugin declares.
- **Two backends are two servers**, each with its port, configuration,
  clients, permissions and database. The client chooses which one it
  speaks to. To take a key from one to the other, the client gets it from
  one, if the key may leave, and registers it in the other.
- With the backend down, the server stays up and answers what the
  catalogue alone can answer. The rest fails with a clear error.

## Consequences

- No routing, no per-backend queues or threads, no operations across
  backends: the contract and the catalogue are smaller.
- Nobody searches or operates on two backends at once.
- Nothing is prepared for several plugins, on purpose. It would take a
  column in the catalogue and the journal, rules to choose a plugin, a
  limit of calls and a state of health per plugin, and a decision on
  operations between two backends. The contract would not change.
