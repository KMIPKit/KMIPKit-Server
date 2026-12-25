# 0037. A key that is born Active in a backend with states of its own

**Status:** Accepted · 2026-12-25

## Context

A client gives a new key an *Activation Date* that has already come, and has a
key it can use at once. The three versions say so in the attribute *State*
(KMIP 2.0, section 4.50; 2.1, section 4.57; 3.0, section 4.67): if the
operation that creates or registers the object "contains an Activation Date
that has already occurred, then the state immediately transitions from
Pre-Active to Active. In this case, the server SHALL set the Activation Date
attribute to the value specified in the request, or fail the request".

With a backend that keeps no state that needs nothing: the state is counted
from the dates
([decision 0018](0018-attributes-in-one-form-and-a-state-that-is-counted.md)).
A backend that keeps *State* got no date at all, and such a request was
answered *Feature Not Supported*. The KMIP bridge is the first plugin that
keeps it, and 97 of the 141 OASIS cases that failed with it stopped there.

Contract 0.2 is closed. It has no way to ask for a key that is Active already:
it takes `create_key`, and then `set_state`.

## Decision

1. **An *Activation Date* that has come is taken to the backend**, in *Create*,
   *Create Key Pair* and *Register*. The key is made, and then `set_state` tells
   the backend *Activate*. The answer to the client waits for both.
2. **The client gets a key that is Active, or none.** There is no key left in
   Pre-Active for it to find, and no answer that says half of it was done.
3. **"Has come" is by the clock of the server**, looked at once, when the
   attributes of the request are read. The date the client gave is the one the
   catalogue keeps. The other server has its own, which is when it was told.
4. **It is one row of the journal with two steps.** Before the second is sent
   the row says so: *the key was made, and its activation sent*. If that note
   cannot be saved, the activation is not sent, and the key is undone.
5. **The undo asks the backend for the state of the key first**, whatever this
   server believes. A KMIP server does not destroy a key that is Active, so
   such a key is revoked, with the reason *Cessation of Operation*, and then
   destroyed. This is so for every creation that is undone with such a backend,
   dated or not.
6. **"Undone" means that nothing is left there.**
   - If the backend clearly refuses to activate, the request undoes the key
     before it answers, and gives the reason of the backend.
   - If nobody knows whether it did, the row is left to the task, as when nobody
     knows whether a key was made.
   - If the undo does not end, the row stays open with the reason, and the task
     goes on. That includes a key whose state moved between the question and the
     destruction: an activation that arrived late.
   - If the backend refuses for good, as when it does not let this server
     destroy, the row ends "failed" with the note `ORPHAN`, and an error in the
     log, as before.
7. **The task says that it takes the row before it destroys**, and that is saved
   by itself. A request that is still at it in another server of the same
   catalogue looks, in the transaction that saves its object, whether anyone
   else has written its row since. If so it saves nothing, touches the key no
   more, and leaves the row to the task: the client is told *General Failure*,
   and that the server undoes it. The number of `attempts` of the row counts
   every write, only grows, and every transaction is `SERIALIZABLE`: so it is
   enough, and nothing changes in the schema. Before, the task kept its write in a transaction that it had open
   while it destroyed. If that server fell half way, the write was lost and the
   key was gone, and the other one saved an object with no key. With up to three
   calls to undo a key there was more time for it.
8. **The object is written as Active**, not as Pre-Active with a date. The
   journal compares the state of the catalogue with the one of the backend when
   it settles a change of state, and the two have to say the same.
9. **The two keys of a pair have a date each.** The backend has the private key
   alone, and the public one is of the catalogue
   ([decision 0033](0033-key-pairs-and-signatures.md)). So one activation is
   sent, for the private key, and the public one takes any date, one that is
   still to come too. One of the two cannot fail and the other not: both objects
   are written together, or neither is.

### What is still refused

With a backend that keeps *State*, for the key it has, *Feature Not Supported*:

| Date | Why |
|---|---|
| *Activation Date* that is still to come | Nothing tells the backend when it comes. It needs a task that looks for the dates that are due |
| *Deactivation Date* | The same. One that has come already is refused too: with it the key would be born Deactivated, which nobody can use |
| *Protect Stop Date* | In KMIP 3.0 it deactivates the key (section 4.67), and in 2.x it does not. The state of a backend is one, for every version |
| Any of the three, with *Add*, *Modify*, *Set* or *Adjust Attribute* | A change of an attribute is not a change of state in the journal. *Activate* does what a date that has come would do |

## Consequences

- Such a creation has one more call to the backend and one more transaction of
  the catalogue. Both calls share the time of one.
- The bridge compares the key with what was asked before it is activated, as for
  any other. It does not look again afterwards: that would be one more request,
  and an *Activate* changes neither the algorithm nor the length.
- A creation whose request takes more than twice the time of a call may be undone
  though it ends well: a task took its row. The client is told *General Failure*,
  and there is no key.
- **An undo that fails counts two attempts and not one**: that it takes the row,
  and why it did not end. The wait between attempts doubles with each, so it
  gets to its longest, 64 times the interval, in half the passes. While the
  server waits for the journal to use a backend that came back, a row has three
  prompt attempts: an undo has two of them, and that of a key whose activation
  was sent has one or two. Then the backend is used again and the row waits its
  turn, as any other.
- Between the two calls there is a key at the other side that is Pre-Active and
  that no client knows. A contract that makes a key already Active would take
  this step away ([`contract-notes.md`](../contract-notes.md)).
- The plugin needs its client at the other server to be allowed to *Revoke*, to
  undo. It needed it already.
- [Decision 0018](0018-attributes-in-one-form-and-a-state-that-is-counted.md)
  said that such a backend gets no date. It gets this one now.
