# 0012. Serializable transactions, and a version on each object

**Status:** Accepted · 2026-12-22

## Context

Requests arrive at once, each on its thread, and later from several nodes
of one server. Two of them may change one object: one activates a key
while another destroys it. If the second writes over the first without
knowing, the catalogue says something that never happened.

There are two ways for this to happen.

- **Inside one transaction**: both read the object, both decide, both
  write. Or both check a rule over several objects, such as "no other
  object has this name", and both pass.
- **Across two transactions**: an operation that goes to the backend
  reads the object in one transaction, calls the backend, and writes the
  result in another. That is how the journal works. Whatever changed in
  between was not seen.

## Decision

1. **Every transaction of the store runs at the isolation level
   `SERIALIZABLE`.** PostgreSQL then guarantees that the transactions
   that commit could have run one after the other. When it cannot, one of
   them fails, and the store answers `Conflict`: nothing of that
   transaction is saved, and it can be tried again whole.
2. **Each object has a version**, a number that grows with each change.
   A change names the version it read, and touches nothing if the object
   has another one now: `Conflict` again. This is what covers the second
   way: the version is carried from the first transaction to the second.
3. **The journal has one open row per object**, by a unique index.
   Opening a second answers `Busy`; ending a row that is already ended
   answers `Conflict`.

## Why not less

- **`READ COMMITTED`**, the default of PostgreSQL, with the version: it
  covers two changes to one object. It does not cover a rule over several
  objects: two requests that give two keys the same name, each after
  checking that nobody had it, would both commit. Every such rule would
  need a lock or an index of its own, thought of in advance, and the one
  that is forgotten is a bug that shows only under load.
- **Locks in the server**, one per object: they stop at the process.
  With two nodes they protect nothing.
- **Row locks** (`SELECT ... FOR UPDATE`): they cover what is read by
  its key, not "no row like this exists".

## Consequences

- **`Conflict` is ordinary.** Whoever uses the store tries the
  transaction again, a few times. It can come from any step, also from
  `commit`, also from a transaction that only reads.
- PostgreSQL may report a conflict that was not one: it errs on the safe
  side. Under heavy load on the same objects, more retries.
- The guarantee holds only if every transaction on the catalogue is
  serializable. Every transaction of the store is; a tool that writes to
  the tables by other means is outside it.
- The chain of audit hashes that is planned, where each line holds the
  hash of the one before, will make every two transactions that write
  audit conflict with each other. That piece will have to choose how;
  this record does not.
