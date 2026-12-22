# 0005. Always PostgreSQL, behind `Store`

**Status:** Accepted · 2026-12-22

## Context

The server keeps a catalogue: which objects exist, their attributes and
states, the journal of operations half done, and the audit trail. A
request changes several of them at once, and a failure in the middle must
leave all or none. A store in memory for tests and laboratories is
tempting, and it is a second implementation whose behaviour on failure
differs from the real one exactly where it matters.

## Decision

- **The core speaks to a trait, `Store`, in the server's own terms**:
  objects, attributes, the journal, the audit trail, and one transaction
  that joins them. No SQL outside its implementation.
- **The implementation is PostgreSQL, in a package of its own**
  (`kmipkit-server-postgres`). The core depends on no database.
- **Always PostgreSQL. There is no store in memory**, not for tests and
  not for a laboratory, which brings its PostgreSQL in the same Docker
  Compose file.
- The interface has a battery of tests. Another database enters by writing
  its package and passing that battery.
- A catalogue belongs to one server. Two servers never share a schema.

## Consequences

- Tests that need the catalogue need a PostgreSQL. Without one they fail
  with a clear message; they are not skipped in silence. In CI it is a
  service container of the job.
- Tests of the core that do not touch the catalogue need no database.
- Which version of PostgreSQL, and which Rust library speaks to it, is the
  decision of the pull request that brings the `Store`.
