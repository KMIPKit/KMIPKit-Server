# 0017. The journal and the gate

**Status:** Accepted · 2026-12-22

## Context

The server keeps its catalogue in PostgreSQL and its keys in one backend,
through a plugin ([decision 0007](0007-one-server-one-plugin.md)). An
operation that makes or destroys a key changes both, and no transaction
covers both. Whatever is cut between them must not lose a key the
catalogue says exists, nor leave in the backend a key nobody knows.

The catalogue already has the table: one row of the journal per operation
that goes to the backend, one open row per object, due at a time
([decision 0012](0012-serializable-transactions-and-a-version-per-object.md)).
The contract already says what an error promises: every kind but
`OutcomeUnknown` promises that nothing changed
([decision 0004](0004-the-trait-is-the-contract.md)). This record decides
how the core uses the two. [`docs/journal.md`](../journal.md) describes
the result, with a test for each case.

## Decision

### The steps, and the rule

1. The intention: the row and the audit line, in one transaction.
2. The call to the backend.
3. The result: the change of the catalogue, the audit line and the end of
   the row, in one transaction.

**An operation that was not answered "success": a creation is undone, a
destruction is finished.** The request repairs once, with what it has in
hand. What is still open afterwards belongs to a task of the server, which
knows nothing but the row and reads everything else again.

### Who has a row

- A row is the request's for twice the time a call to the plugin may
  take: the call, and one more to repair. Then it is due, and the task of
  any server on that catalogue may take it.
- Inside one process a set of the objects being worked on says the same
  exactly: the task never calls the backend about a key while a request
  of its own server does, however long it takes.
- Between servers, the catalogue decides. The object and the end of its
  row are saved together, and the task writes the row before it destroys
  a key and ends it in that same transaction. Of two transactions that
  write one row the catalogue lets one pass, so a request that is late
  cannot save an object whose key the task is destroying. That transaction
  of the task stays open while the backend is called: it is the one place
  where the core holds the catalogue during a call, and it is one row at
  a time, in the background.

### A creation is never repeated

The task looks for the key by its label, the identifier of the object,
and destroys every key that has it: "look, then undo". The client asks
again and gets another object. Repeating a creation would need the
request, which the journal does not keep, and would make a key nobody
asked for any more.

- **An empty answer proves nothing at once.** A real server was seen to
  create a key six seconds after the plugin gave up. The task keeps
  looking for a time that is a setting, 300 seconds unless told, counted
  from when the row stopped being the request's, and only then ends the
  row "failed".
- **`AlreadyExists` for an identifier made a moment ago** can only be the
  key of this very call, arrived by another way. It is treated as an
  unknown outcome, not as a refusal.
- **The identifier** is a random UUID (RFC 9562, version 4), made with the
  random numbers of OpenSSL before the first step. No package was added
  for it.

### A destruction is finished

`destroy_key` is not an error for a key that is gone, so the task repeats
it until the backend answers, and then the catalogue says *Destroyed*
(*Destroyed Compromised* for an object that was compromised) with no
reference. An error that promises nothing changed ends the row "failed":
`Unavailable` too when it is the request that hears it, since the client
is there to ask again; when it is the task, `Unavailable`, `NoSpace` and
`OutcomeUnknown` are tried again later, and any other is the last word of
the backend.

*Destroy* is for an object that is *Pre-Active*, *Deactivated* or
*Compromised* (KMIP 2.1, sections 6.1.15 and 4.57). What the client may not see is
answered as an object that is not there
([decision 0014](0014-a-client-is-an-enrolled-certificate.md)).

### A commit that is cut half way

`Unavailable` at `commit` does not say whether the transaction was saved.
The core then has three answers, not two: saved, not saved, **nobody
knows**.

- To find out, it first writes the row of the journal that the lost
  transaction wrote, in a transaction it never saves. The catalogue
  answers that write only when the lost transaction is over. Then it
  reads. Reading alone can come too early, while PostgreSQL is still
  saving, and "not there" would be a lie that destroys a key.
- When the catalogue cannot be asked, nobody knows. After a creation the
  key is **not touched**: if the object was saved it is whole; if not,
  the row is open and the task undoes it. After a destruction the task
  finishes it. In both the client is told it failed.

### The gate

Every call to the plugin goes through one place, which keeps what
section 3.9 of the design asks of the core:

- never more calls at once than `max_concurrent`; the wait counts towards
  the deadline, and a call still waiting at its deadline is answered
  `NoSpace` without reaching the backend;
- `checked` again, whatever the plugin did in `open`;
- a panic of the plugin is `OutcomeUnknown`;
- a backend that says it is down is not called by requests until the
  task has had a pass with it back.

Nothing cuts a call short: the plugin is in the process of the server
([decision 0003](0003-a-synchronous-core-one-thread-per-connection.md)).

A backend that erases a key some days after it is asked is accepted,
says the contract, "only if the configuration allows it". No setting
allows it yet, so with such a backend *Destroy* is not offered.

### The audit trail

Every item of a batch has its line, also those the door answers itself
and every refusal. **What cannot be audited is refused.** The outcome is
`success`, `failed: ` and the name of the result reason, or `unknown:
left to the journal`: never the message of an error, which may repeat
what a client sent or what a backend said.

### What the door gives an operation

`Call` gains the client as the plugin is told of it (its name, the
SHA-256 of its certificate, its subject and its issuer), the number of
the request as sixteen bytes, the permissions, and `fits`: whether the
response is still within the *Maximum Response Size* with this answer,
asked before anything changes
([decision 0013](0013-what-the-door-answers-when-it-cannot-do-what-it-is-asked.md),
point 8). `Operations` gains `audit`, for the lines of the door.

### *Create* takes three attributes

*Cryptographic Algorithm*, *Cryptographic Length* and *Cryptographic
Usage Mask*, each once. Any other is refused with *Unsupported
Attribute* until the model of attributes exists: an attribute accepted
and not kept would be a lie.

### Dependencies

None is added to what the server ships. The tests of the core use the
catalogue on PostgreSQL and the fake backend, as development
dependencies: packages of this repository.

## Consequences

- **A backend that keeps its keys and has no labels can be left with an
  orphan**, when the outcome of a creation is unknown or the server falls
  with the reference in hand. The row ends "failed" with a note that
  starts `ORPHAN POSSIBLE` and the log has an error. A column for the
  reference would not help the first case, which has no reference.
- A client may be told that a destruction failed and find the object
  destroyed. It asked for it.
- A client may be told that a creation failed and the object exist, when
  the catalogue went away exactly while it saved it. It is whole, and the
  client can find it and destroy it.
- Every item writes to the catalogue, *Query* too. The cost is measured
  when the operations that only use a key arrive.
- A statement of the catalogue has no deadline yet. Waiting for a commit
  that was cut takes as long as PostgreSQL takes to give up the
  connection that died.
- `Store` must keep its rule 3 for the rows of the journal as PostgreSQL
  does: a write on a row waits for, or loses to, a transaction in flight
  that wrote it. A test of the core holds PostgreSQL to it.

## Considered and not done

- **Keeping the catalogue locked during the call of a request.** It
  would make the two systems one, at the price of a connection to
  PostgreSQL held for as long as a backend takes, for every request.
- **A column of the journal for the reference.** A change of the schema
  for the one case it helps: a backend without labels, when the catalogue
  fails and then the destruction fails too.
- **Deciding at once that an empty `find_key` means no key.** It is what
  the design said, and what a real server proved wrong.
