# 0010. PostgreSQL 18, spoken to with the crate `postgres`

**Status:** Accepted · 2026-12-22

## Context

The catalogue is always PostgreSQL, behind `Store`
([decision 0005](0005-always-postgresql-behind-store.md)). That record
left two things for the pull request that brings the `Store`: which
version of PostgreSQL, and which Rust library speaks to it.

What the library must fit:

- The core is synchronous, one thread per connection
  ([decision 0003](0003-a-synchronous-core-one-thread-per-connection.md)),
  and so is the contract of the plugins. The catalogue is called from
  those threads, between two calls to a plugin.
- TLS is already OpenSSL, through `kmipkit`. A second TLS library is a
  second thing to configure, to update and to audit.
- A dependency has a permissive licence, one of `deny.toml`.
- No `unsafe` code of ours, and nothing from outside that needs a C
  library the server did not need before.

## Decision

1. **PostgreSQL 18.** The tests run on the official image `postgres:18.7`,
   pinned by its digest in `scripts/test-postgres.sh`, the same in CI.
   The store refuses to open an older server, because it is not tested
   there. A newer one opens. Version 18 is supported by its project until
   November 2030; 19 is at its first release, 19.0, and a catalogue of keys
   does not start on a first release. Nothing the store uses is new in 18: the
   reason for the floor is what is tested, not a feature.
2. **The crate [`postgres`](https://crates.io/crates/postgres) 0.19**,
   with [`postgres-openssl`](https://crates.io/crates/postgres-openssl)
   0.5 for TLS. Both are of the project
   <https://github.com/sfackler/rust-postgres>, MIT or Apache-2.0. The
   last release of `postgres` is 0.19.15, of December 2026; it asks for
   Rust 1.85.
3. **The pool is ours**: a list of idle connections, in a few lines of
   `kmipkit-server-postgres`. A transaction takes a connection for as long
   as it lasts.
4. **Statements are constants with parameters**, all in one file
   (`src/sql.rs`), and the battery of the store runs every one of them
   against the pinned PostgreSQL. That is the check they get: none is
   checked when the program is compiled.

## The candidates

| | `postgres` | `sqlx` 0.9 | `diesel` 2.4 |
|---|---|---|---|
| Calls | Synchronous | Asynchronous only | Synchronous |
| Runtime | `tokio`, hidden: see below | One of ours to start and to block on, in every thread | None |
| TLS | OpenSSL, the crate `openssl` the workspace has | `native-tls` (OpenSSL on Linux, through one more crate) or `rustls` | That of `libpq`, a C library |
| Statements checked when compiling | No | Yes, with macros that need a database, or saved answers of one, to compile | Yes, written in its own Rust form, not in SQL |
| Schema changes | Not included | Included | A second crate |
| Needs to build | Nothing new | Nothing new | `libpq` and its headers, or its sources compiled in |
| Licence | MIT or Apache-2.0 | MIT or Apache-2.0 | MIT or Apache-2.0 |
| Last release | 0.19.15, December 2026 | 0.9.1, November 2026 | 2.4.1, December 2026 |

- **`sqlx` was left** because it is asynchronous only. Every call of the
  store would start or borrow a runtime and block on it, in code of ours,
  and the core would be one `await` away from becoming asynchronous. Its
  checked statements are its best part, and they make the build need a
  database or a folder of saved answers that must be kept in step.
- **`diesel` was left** because it speaks through `libpq`: a C library to
  install to build and to run, with `unsafe` bindings, and its own TLS
  set-up apart from the one of `kmipkit`. Its checked statements are not
  SQL: the statements of a catalogue should be readable by who operates
  PostgreSQL.
- **`tokio-postgres` directly** is what `postgres` wraps. Using it would
  be writing that wrapper again.

## What comes with it

- **`tokio` enters the build.** `postgres` is `tokio-postgres` with a
  runtime inside: each connection owns a `tokio` runtime of the
  current-thread kind, with no threads of its own, and each call blocks
  the calling thread until it has its answer. No code of this repository
  names `tokio`, starts a runtime or writes `async`. The core does not
  depend on it: only `kmipkit-server-postgres` does. Decision 0003 said
  `tokio` enters only with the gRPC adapter; it stays true of the code we
  write, and stops being true of the build.
- The other new crates are those of the protocol (`postgres-protocol`,
  `postgres-types`, with the hashes of the password exchange) and of
  `tokio`. Each can be used under MIT or Apache-2.0, some with the
  Unicode licence for their tables: `deny.toml` does not change.
- **Checked statements are given up.** A statement that is wrong fails in
  the tests, not in the compiler. It is kept small: the statements are
  few, in one file, and a store that passes the battery has run them all.
- **What the libraries log.** Through the crate `log`: the text of each
  statement at the level `debug`, which has `$1`, `$2` and no values, and
  the notices of the server at `info`. A test reads every record and
  looks for the password.
- A connection keeps a copy of the password in memory, in the library,
  for as long as the store lives: it is needed to connect again.
