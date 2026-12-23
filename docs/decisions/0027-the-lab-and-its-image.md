# 0027. The lab, its image, and how conformance is shown

**Status:** Accepted · 2026-12-23. It replaces the list of cases of a test
that [decision 0017](0017-the-journal-and-the-gate.md) began.

## Context

The first stage of the server is for a laboratory. Until now, to start it
took an authority, certificates, a master key, a PostgreSQL and a file with
all of them: more than somebody who only wants to look will do. Making that
easy has a danger of its own. What starts with one command and works is
what ends up holding keys that matter.

And what the server passes was said by a list of cases in a test, which
nobody but its author reads.

## Decision

### The lab

1. **`kmipkit-server lab <lab file> <folder>` makes what a server needs and
   serves.** The lab file is a configuration file without what the lab
   makes: `clients` and `plugin` are refused in it, and of `listen` only
   `address` is left. There is one reader of the file and one server; the
   lab writes what it made in what was read, and goes on as `run` does.
2. **It cannot be taken for a server that matters.**
   - It says so in two lines, each time it starts, whatever the level of the
     log.
   - Every file it makes is called `test-...`, and every certificate, its
     authority too, `TEST ...`. A folder that has other files keeps them:
     no name of the lab is one of the examples of the documentation.
   - The key of the authority is dropped when the certificates are signed,
     and is in no file. So nobody can enrol one more client in a lab, nor
     make another server its clients would trust.
   - The certificates end after 60 days, and are made again, all of them, by
     the lab that starts when they have. The master key is not: the keys of
     the catalogue are sealed with it.
   - **Its catalogue has another owner.** A catalogue belongs to one plugin,
     by its name ([decision 0007](0007-one-server-one-plugin.md)). That of a
     lab is written as of `software, in a lab`, so `run` does not open it
     and a lab does not open that of a server.
   - It listens on `127.0.0.1` unless its file says otherwise, and warns if
     it does.
3. **Four clients, which may ask for everything.** Several, because that a
   client does not see the objects of another is one of the things to look
   at; and because the cases of one version leave objects that a search of
   the next would find.
4. **The certificates are made by the code that made those of the tests**,
   moved to a module of its own (`door::certificates`, behind the feature
   `lab` of the core). It is the only thing the program takes of what was
   for tests: the stores that fail on purpose stay out of it.

### The image

5. **Built from the sources, and pushed nowhere.** The base images are
   pinned by digest: the official one of Rust, to build, and the
   *distroless* one of Debian 13 with a C library, to run. The second has
   OpenSSL 3.5 and no shell, no package manager and no program.
   The user is 65532, by number. The CI looks at the image it built: the
   user, that no shell starts, and that no key is among its files.
6. **PostgreSQL without a network.** The connection to a PostgreSQL that is
   not local goes over TLS and no setting turns that off
   ([`catalogue.md`](../catalogue.md)). In `deploy/compose.yaml` it is
   local: a Unix socket in a volume the two containers share. So there is no
   certificate to make for it and no exception to the rule, and nothing else
   on the machine can reach the database. The password is asked for on the
   socket too.
7. **The password is in `deploy/.env`**, which is not committed, and gets to
   each container as a file. The one of the server is for its user alone,
   or the server refuses it. Compose writes no such file in a container
   whose own files are read-only, so `read_only` is not set: the user owns
   nothing of the image and has no capability.

### `health`

8. **`kmipkit-server health <address>` opens a connection, says nothing, and
   waits for the server to close it.** A port that is open says that the
   system listens; that the connection is closed says that the server took
   it. It needs no certificate, so there is none in the image, and it asks
   for no operation, so it leaves no line in the audit trail. It says that
   the server attends, and not that its backend is well.
9. **A connection from the machine itself that ends without a word is
   logged at `debug`**, and not at `info` as every other handshake that
   fails: a probe every few seconds would bury the rest. From any other
   address it still has its line. The listener of `kmipkit` tells such a
   connection by its text alone; if the text changes, a test fails, and
   what happens meanwhile is that the line is back.

### Conformance

10. **`docs/conformance.md` is written by a command**, `cargo xtask
    conformance`, from what the player of the OASIS cases and the battery of
    KMIPKit say of a lab that is running. The same command makes it on a
    laptop and in the CI, which fails if the page that was committed is
    another.
11. **All the cases of four profiles are played, and those that fail are
    written with their reason** (`conformance/expect-fail-*.txt`), instead of
    a list of those that pass. A case that is not in the file and fails, and
    one that is and passes, fail the run.
12. **A new line in those files cites the specification and has a decision
    record.** Today there are eight:

    | Case | Whose is it |
    |---|---|
    | BL-M-15 to 19 and BL-M-21 of KMIP 3.0 | The server's: it has no users, groups nor credentials yet |
    | BL-M-20 of KMIP 3.0 | The draft's: the case expects *Item Not Found* where section 6.1.41 says *Object Not Found* ([decision 0020](0020-an-object-in-two-parts-and-obliterate.md)) |
    | CS-BC-M-13 of KMIP 2.0 | The player's: it does not let the output of a random IV vary, as section 4.1.1 of the profiles does ([decision 0026](0026-encrypt-and-decrypt.md)). It is corrected in KMIPKit, and then its line goes |

13. **KMIPKit is taken at f5005f24**, where its player compares the answer
    of *Get Attribute List* in any order: SKFF-M-9 of KMIP 3.0 passes.

No dependency is new.

## Consequences

- From a clean copy, two commands start a server, and a third plays against
  it what the project says of itself.
- A change that makes a check of the battery pass, or fail, changes the
  page: it is made again in the same pull request, and the change is seen.
- **The numbers of the battery depend on the OpenSSL of whoever runs it**: a
  client with one older than 3.5 has no hybrid key exchange to try, and
  counts a check less for each version.
- **The battery finds wrong results, and they are published.** Some are what
  the server was decided to do: in KMIP 3.0 every *Revoke* compromises
  ([0019](0019-a-change-of-state-and-the-backend.md)); a *Create* is not
  undone ([0024](0024-the-undo-of-a-batch.md)); a key is given in the format
  it was registered in ([0025](0025-the-formats-of-a-key.md)). Others are
  work to do, such as a *Query* that names no object types, and *Quantum
  Safe*, which is kept and not acted on.
- Who takes the lab file to `run` has to write what the lab made. That is on
  purpose: the step from a lab to a server is not a word in a command.
- The image has no shell to look around with. What is in its volumes is read
  with `docker compose cp`.

## Alternatives

- **Options in the command line for the catalogue of the lab.** It would be a
  second way to say what the configuration file says.
- **A lab that writes a configuration file for `run`.** It would be the
  shortest way from test certificates to a server that does not say that
  they are.
- **TLS between the two containers.** One more certificate to make, to give
  to PostgreSQL and to renew, to protect a connection that does not leave
  the machine.
- **A health check that speaks KMIP.** It needs a certificate of a client,
  and writes in the audit trail every time.
- **SQLite, to have no PostgreSQL to start.** Decided before:
  [0005](0005-always-postgresql-behind-store.md).
