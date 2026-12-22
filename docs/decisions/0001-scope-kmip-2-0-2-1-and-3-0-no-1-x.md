# 0001. Scope: KMIP 2.0, 2.1 and 3.0, no 1.x

**Status:** Accepted · 2026-12-22

## Context

KMIPKit-Server is a standard KMIP server that a vendor adapts to its
product by writing a plugin, without touching the server. The server
carries the protocol, the clients, the permissions, the catalogue of
objects, their states and the audit trail; the plugin keeps the key
material and does the operations with it.

It is built on the [`kmipkit`](https://github.com/garaguv/KMIPKit)
library, which reads and writes every request and response of KMIP 2.0,
2.1 and 3.0, and nothing of KMIP 1.x. KMIP 1.x encodes attributes and
several messages in another way: serving it would be a second protocol
layer to write, test and keep.

## Decision

- **The server speaks KMIP 2.0, 2.1 and 3.0, from its first stage.**
  *Discover Versions* answers 3.0, 2.1 and 2.0, and the server answers in
  the version of the request.
- **It never speaks KMIP 1.x.**
- KMIP 2.0 and 2.1 are OASIS standards. **KMIP 3.0 is a draft**: the server
  follows the committee drafts of the specification, the profiles and the
  test cases, and changes with them. A change of the draft that changes
  what the server must pass is a new record.
- It is not an HSM, nor a replacement of the console of one; not a plain
  translator (it has its own catalogue, states and permissions); not a
  certified product (FIPS 140 and Common Criteria are processes apart);
  and not one door in front of several backends
  ([0007](0007-one-server-one-plugin.md)).
- It is not for production until a later record says so. The front page
  says it.

## Consequences

- A client that speaks only KMIP 1.x cannot connect. VMware vSphere asks
  for KMIP 1.1, and MongoDB uses 1.2 by default. The front page says so, so
  that nobody finds out by trying.
- The differences between the three versions stay where they already are,
  in `kmipkit`.
- What the server passes of KMIP 3.0 is measured against a draft, and is
  said that way.
