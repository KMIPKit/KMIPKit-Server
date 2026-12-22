# 0015. The dependencies of the door

**Status:** Accepted · 2026-12-22

## Context

The door and the executable need four things the workspace did not use
directly: to read a certificate, to write a log, to read a configuration
file, and to be told to stop. A new dependency is a written decision
(`CONTRIBUTING.md`).

## Decision

| Crate | Where | Why | Licence | New in the build |
|---|---|---|---|---|
| [`openssl`](https://crates.io/crates/openssl) 0.10 | the core | The fingerprint of a client's certificate, its subject in DER, and whether a key signed it. The tests make their certificates with it | Apache-2.0 | No: `kmipkit` and the catalogue use it |
| [`log`](https://crates.io/crates/log) 0.4 | the core, the executable | What the server logs. `kmipkit` logs through it too. The executable writes the lines to the standard error itself, in a few lines | MIT or Apache-2.0 | No |
| [`saphyr-parser`](https://crates.io/crates/saphyr-parser) 0.4 | the executable | Reads the YAML of the configuration file. The parser `kmipkit` reads its profiles with | MIT or Apache-2.0 | Yes, with `arraydeque` and `thiserror` (both MIT or Apache-2.0) |
| [`signal-hook`](https://crates.io/crates/signal-hook) 0.4, without its default features | the executable | `SIGTERM` and `SIGINT` set a flag the door looks at. Catching a signal needs `unsafe` code, and ours has none | MIT or Apache-2.0 | Yes, with `signal-hook-registry` and `errno` (both MIT or Apache-2.0) |

- **The listener is that of `kmipkit`**, and no TLS code is ours
  ([decision 0006](0006-how-the-server-depends-on-kmipkit.md)). What it
  lacks for a server is asked of the library, not written here.
- **YAML, because the library's own files are YAML**, and an operator of
  the server knows them. Only the events of the parser are used: the file
  is plain maps, lists and texts, with no anchors, aliases or tags, and
  the reader of the executable refuses a key it does not know. No `serde`.
- **No crate for the command line**: two commands and one argument.
- **No crate for the log's output**: a level and a line.

## Consequences

- Four crates are new in `Cargo.lock`, and two more that only they use.
- The server builds and runs on Unix only: the permissions of the files
  with secrets are those of Unix, and so are the signals.
