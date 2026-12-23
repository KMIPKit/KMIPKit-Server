# 0023. An attribute the backend keeps

**Status:** Accepted · 2026-12-23

## Context

A plugin says which attributes its backend keeps and applies itself,
`Capabilities::keeps`, and the contract has a call to take a change of
them there: `set_attributes`, "the server calls it before it changes its
catalogue, as with `set_state`" ([`contract.md`](../contract.md)). A
change of state already goes that way
([decision 0019](0019-a-change-of-state-and-the-backend.md)). The
operations that change one attribute
([decision 0022](0022-the-attributes-one-at-a-time.md)) refused such an
attribute until the journal could carry it.

Two places change, the backend and the catalogue, and anything may be
cut in between ([decision 0017](0017-the-journal-and-the-gate.md)).

## Decision

1. **The journal carries the change when the backend keeps that
   attribute and the object has a key in it.** *State* is not one of
   them: it has its own call. Any other change stays one transaction of
   the catalogue.
2. **The rules first, in the catalogue.** Whether the client may, the
   state, the values the object has: all of decision 0022 is looked at
   in the transaction that opens the row, and a request that is refused
   there never reaches the backend.
3. **The backend first.** The steps are the three of the journal: the
   intention, `set_attributes`, and the object with its line and the end
   of the row. If the backend refuses, the client is told its reason and
   the catalogue does not change, its *Last Change Date* neither.
4. **A row that is left open is settled by what the backend says: the
   catalogue follows the backend.** The task asks `describe_key` and
   writes, for each attribute the backend keeps that has one value, the
   value the backend has. If nothing differs it looks again for
   `look_for_seconds`, as for a change of state, and then ends the row
   "failed": the backend did not change it, and the client asks again.
   The row does not say what was asked: the journal keeps no value of an
   attribute, which could be a text of a client.
5. **An attribute the backend does not say is deleted from the catalogue
   only if a client may delete it** (decision 0022, point 1). A backend
   that forgets to say a *Cryptographic Usage Mask* does not make the
   catalogue lose it.
6. **An attribute with several values is not taken to the backend**, and
   the request is answered *Feature Not Supported*. `AttributeChange`
   has the attributes to set and the tags to delete: it cannot say which
   of several values changes ([`contract-notes.md`](../contract-notes.md)).

## Consequences

- With the software plugin, which keeps no attribute, nothing changes.
  The fake backend keeps *Cryptographic Usage Mask*, which no client may
  change, so the tests have a backend of their own that keeps
  *Description* (`tests/lab/keeper.rs`), around the fake one.
- A settlement may write in the catalogue more than the request asked
  for: any attribute the backend keeps whose value differs. That is what
  "the backend keeps it" means, and nothing else compares them
  ([`journal.md`](../journal.md), "What it does not do yet").
- A *Name* a backend kept could not pass: it has several values (point
  6). If it could, the rule of a unique name would have to be asked of
  the catalogue before the backend, and held until the end.
