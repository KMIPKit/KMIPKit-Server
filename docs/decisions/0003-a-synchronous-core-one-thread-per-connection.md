# 0003. A synchronous core, one thread per connection

**Status:** Accepted · 2026-12-22

## Context

`kmipkit` is synchronous first: its listener, its codecs and its types
need no runtime. A key management server spends its time waiting for a
backend (an HSM, another server) and for the database, with a number of
clients that is counted in hundreds, not in hundreds of thousands. Code
that reads top to bottom is easier to audit, and auditing is what this
server most needs.

## Decision

- **The core is synchronous: one thread per connection, with a limit on
  how many there are.**
- **The plugin is called on the thread of the connection.** The plugin
  says how many calls it takes at once, and the core counts them and never
  lets more in. A request that finds no room waits, and the wait counts
  towards its deadline.
- There is one background task, the one that finishes or undoes what a
  failure left half done. Others may come later.
- **`tokio` enters only in the gRPC adapter, when it arrives.** The core
  never sees it.

## Consequences

- A plugin compiled into the server cannot be cut off: if it does not look
  at its deadline, the client waits as long as the plugin takes. The
  checker tests that a plugin looks at it. A plugin in a process of its own
  can be cut off for real.
- The number of connections is bounded by threads. That is enough for the
  users this server is for; if it stops being so, a new record changes it.
- No asynchronous runtime among the dependencies of the core.
