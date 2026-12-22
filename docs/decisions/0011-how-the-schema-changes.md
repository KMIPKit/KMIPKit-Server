# 0011. How the schema of the catalogue changes

**Status:** Accepted · 2026-12-22

## Context

The tables of the catalogue will change: each piece of the server adds
what it needs. A server that starts must find the schema it was written
for, and a catalogue holds what cannot be made again. Two servers may
start at once on one catalogue: a mistake today, and the plan for later,
when one server has several nodes.

## Decision

1. **A schema change is a numbered SQL file** in
   `server/kmipkit-server-postgres/migrations/`: `0001_catalogue.sql`,
   `0002_...`. The files are inside the executable. The number is the
   order.
2. **They are applied when the catalogue is opened**, by the server
   itself, one at a time, the ones the catalogue lacks. Each in a
   transaction of its own, with the row of the table `schema_migrations`
   that says it is applied: a change is applied whole or not at all.
3. **A file that has been released is never edited or removed.** What
   changes next is a new file. Until the first release, the files can
   still be rewritten: nobody has a catalogue to keep.
4. **Changes go forward only.** There is no file that undoes a change.
   Going back is restoring a copy of the catalogue made before.
5. **A catalogue ahead of the program is refused.** If it has a change
   the program does not know, a newer server has used it and may have
   written what this one cannot read: it does not open, and says which
   change the catalogue has and which the program knows. A catalogue
   whose changes are not, in order, the first ones of the program is
   refused too.
6. **One server at a time changes the schema.** Opening takes a lock of
   PostgreSQL (an advisory lock of the session) before it looks at the
   schema, and frees it when the schema is up to date and the plugin is
   checked. A second server waits, and then finds nothing to do. If the
   first dies, PostgreSQL frees the lock.
7. **No library for this**: the list of files, the table and the lock
   are a hundred lines of `src/schema.rs`.

## Consequences

- An operator does not run a tool before a new version: starting it is
  what changes the schema. The role of the server needs the right to
  change its own schema. A change that takes long makes that start take
  long.
- Starting an older version after a newer one fails, with a clear
  message. That is on purpose.
- A change that is not compatible with the version still running (in a
  server with several nodes, updated one by one) needs more than this:
  it is for the pull requests that bring several nodes.
- The files are not checked against what was applied: a catalogue whose
  tables were changed by hand is not noticed.
