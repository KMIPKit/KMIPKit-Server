# 0063. The chain of the audit trail

**Status:** Accepted · 2026-12-26

## Context

The audit trail was a table: whoever can write in it could change it, and
nothing would say so. The design asks for a chain of hashes, for the lines to
be sent out, and for a command that checks both. Two things pull apart:

- A line is saved in the transaction of the change it tells of
  ([`journal.md`](../journal.md)), and that does not change.
- Transactions are serializable, and there are many at once
  ([decision 0012](0012-serializable-transactions-and-a-version-per-object.md)).
  If a line had in it the hash of the one before when it is saved, no
  transaction could be saved until the one before it was: every request that
  changes something would wait for the disk in one queue, and those that read
  the end of the chain at once would lose and try again.

## Decision

1. **A line has two hashes.** `line_hash` is over all its fields, its number
   and its time, and is saved with it. `hash` is over its place, the `hash`
   of the place before and its `line_hash`.
2. **The place is given a moment later**, by a task of the server, to the
   lines that are saved and have none, a thousand at a time. It takes the lock
   of the one row of `audit_chain`, so there is one chain however many servers
   do it, and its transaction is not serializable, so no request waits for it or
   loses to it. That is the one change a line has in its life.
3. **What that costs is a second.** The task rests that long when it has
   nothing to do. A line taken out of the database before it has its place
   leaves no trace. Whoever can do that can also put a trigger that does it
   always; a chain in the transaction would have shown a hole, at the price of
   the queue. The lines that are changed, and those the server did not write,
   take their place with the hash they came with, and are found there.
4. **The bytes that are hashed are written down**
   ([`audit.md`](../audit.md#how-the-hashes-are-made)), with a name and a
   version at their start, the length of each text before it, and none told
   apart from empty. Another way to write them is another version, and a column
   that says which lines have which.
5. **A key, if the operator gives one.** A chain of plain hashes can be made
   again by whoever can write the table. With `audit.key_file` both hashes are
   HMAC-SHA-256, and it takes the key too, which is in a file of its owner as
   the other secrets and never in the database. It does not stop who
   administers the machine. It is an option and not the default because a key
   that is lost leaves a chain nobody can check.
6. **A catalogue has the key it was first opened with, or none, for good.** A
   chain that changed half way would let whoever writes the table say that the
   change was earlier than it was. The catalogue keeps an HMAC of a constant,
   and with another key it does not open.
7. **The lines are sent to a file or to the standard output**, one JSON object
   each, with both hashes: that is what finds a chain cut at its end or made
   again. The row of `audit_chain` keeps up to where, and it is written after
   the outside took them: at least once, never none. Before it sends
   more the server looks at the last line it sent: if it is not there, or is
   not the same, somebody wrote in the table, and it says so and sends nothing.
   It has the hash of that line in its memory, so after it is started again it
   only sees that the line is there.
8. **If the outside takes nothing the server goes on**, and says it once in its
   log and in `kmipkit-server status`. With `audit.refuse_after_seconds`, past that time it performs no
   operation until it can send again; what the door answers itself, such as
   *Query*, goes on.
9. **`audit verify` reads and changes nothing**, stops at the first line that
   does not fit, and ends with 3 if something is broken and 4 if it could not be
   read, so that nobody takes one for the other.
10. **The lines a catalogue has already enter the chain**, in the order of
    their numbers. The program makes their hashes, in the transaction of the
    schema change, because the database is not to have the key. A server from
    before cannot write in the table after it.
11. **The outcome of a line has 64 KiB at most**; its other fields had 1024
    bytes already. What a client asks ends in a few words of the server's. Only a
    change of the configuration
    ([decision 0062](0062-the-identity-of-the-clients.md)) writes more, and it is
    what the operator wrote.

## Consequences

- What it protects from is a table, in [`audit.md`](../audit.md), and it
  promises no more: the plain chain finds mistakes and clumsy hands, the key
  finds who has the database, and the lines sent out find who has the server,
  if they are where that person is not.
- It costs a request about a third of a millisecond
  ([`performance.md`](../performance.md)).
- **Several servers with one catalogue** may each have a chain, which is what the
  design wants later: a row of `audit_chain` for each, a column in `audit`
  with whose the line is, places that are unique for each, and whose it is
  among what is hashed. The lines that are chained now would be those of
  the first. Nothing here is written so that it could not be.
- Not done: syslog over TLS (RFC 5425), which needs a client of its own, with
  its certificates and its way to try again, for what the collector of the
  machine does already; changing the key; and taking old lines out of the
  table, which today breaks the chain.
