# 0031. A plugin in another process: its own side

**Status:** Accepted · 2026-12-23

## Context

Decision [0030](0030-a-plugin-in-another-process.md) wrote the side of the
server: it connects to a plugin in a process of its own, over a Unix socket,
with the messages of [0029](0029-the-messages-of-grpc.md). What makes a
process of a plugin was missing, and whoever starts it.

Contract 0.1 is closed and does not change.

## Decision

### 1. A library, and `main` in one line

`contract/kmipkit-plugin-process`, Apache-2.0: a manufacturer builds a
closed plugin on it. It takes anything that implements `Plugin`, which knows
nothing of processes. `run` reads the command line and writes the log;
`serve` is for a program that has its own.

**Each call of the contract is one entry of one table** (`session.rs`): its
name, whether it changes something, its messages and the function it is. A
test fails if the `.proto` has a call that is not there, and another if the
server does not take a call for the same: that it changes something, or that
its answer has data.

### 2. The socket

- **The one thing that says where is `--socket`, a whole path.** Nothing
  else is read: no address, no port, no abstract socket, no environment
  variable. The code has no TCP to call, but for what `tokio` brings inside.
- **The folder is private before there is a socket in it.** What is above
  it is looked at first, from the root, as the server does, and nothing is
  made where others can write. Then it is made `0750` if it is missing. If
  it is there, it must be of the user of the plugin, with nothing for others
  and no writing for its group. No symbolic link is followed.
- **The kernel makes the socket `0660`**, with a umask that is set for that
  instant. There is no `chmod` after `bind`.
- **A file of the folder, `.lock`, is locked** while the plugin runs, so two
  plugins do not share it. Only the user of the plugin can open that file.
  The folder itself could be locked by anyone in its group, who would keep
  the plugin from starting. A socket that is there already is removed only if it is a
  socket, is of this user and nobody listens at it.
- It does not run as root, which the server would refuse too.

### 3. Who is served

- **The kernel says who connects** (`SO_PEERCRED`), before a byte is read.
  Any user but `--server-user` is closed without an answer, and the log has
  its number. A user in the group of the socket can open it, and gets no
  further.
- **One connection at a time.** The server has one, and opens another when
  it lost the first. A second one waits up to 5 seconds for its turn, which
  is what the server needs when it changes one for the other, and then is
  closed.
- **The turn passes when nothing is left of the connection before**: its
  calls have ended, though it was cut, and its backend is closed. So the
  journal of the server, which looks for a key after a creation that was
  cut, does not look while the creation is still going on.
- Nothing but `Greet` is answered until there was one with a version in
  common.

### 4. What arrives is measured before it is read

| What | What the server is told |
|---|---|
| A message larger than `max_message_bytes` and 4 MiB, by its header | `NoSpace`, in the answer. For a call that is not about keys, the status RESOURCE_EXHAUSTED |
| One that is compressed, is cut, is longer than it says, has more than 65536 entries, or is not of the contract | The status INVALID_ARGUMENT |
| A call that does not exist | The status UNIMPLEMENTED |
| A deadline that has passed, counted from when the request began to arrive | `Unavailable`. It is looked at again when the call has its place, and when its thread starts |
| More calls than `max_concurrent` | They wait for a place until a tenth of their time is left, and are `NoSpace`, as when the server has no place itself ([0030](0030-a-plugin-in-another-process.md), point 4). For `health`, the backend is degraded and not down |

**None of them reaches the plugin.** The last one happens to a server that
does all well: it forgets a read at its deadline, and the plugin may still be
at it. A change that waited until its own deadline would have no answer in
time, and the server would lose the connection for everybody.

**A plugin is said to take 512 calls at once at most**, whatever it says:
that is what a connection has. The backend is wrapped in `checked`
too, if its author did not.

An answer has the limits of 0030 before it is sent. One that does not fit
is `OutcomeUnknown` if the call changed something, and `Unavailable` if not.
A page of keys that does not fit is asked for again, shorter.

**What it does not defend from its server:** its time and its memory. A
server that breaks the contract can keep every place taken. And it can have
in memory 512 requests on their way and as many more as calls run, up to 512,
that it has forgotten: 1024 at most, each of `max_message_bytes` and 4 MiB,
and more when it is read if it is many small entries. That is gigabytes. Only
the user of the server can do it, and it is the server that would be without
a plugin.

**The unit has no `MemoryMax=`**: the system would kill the plugin in the
middle of a creation, and what is right depends on the backend. Whoever
installs one can write it.

### 5. How it ends

`SIGTERM` or `SIGINT`:

1. The socket is removed. Nobody else comes in, and the connection begins
   nothing new.
2. The calls under way have 30 seconds to end, and their answers are sent.
3. The backend is closed, and has 10 seconds.
4. **A call that changes something is waited for without a limit.** The
   library never cuts one: if it must be cut, the system does it (90 seconds
   in the unit). One that changes nothing and hangs is left, and the process
   ends with an error.

A call whose connection is cut goes on to its end too.

### 6. Secrets

- **Erased:** the buffer in which a request is put together and the one an
  answer is written in, which never grow; and the `Secret`s of the contract.
- **Not erased:** the buffers of `h2` and of the kernel, on the way in and
  **on the way out**. `h2` copies into its own an answer of less than 256
  bytes, and up to 256 bytes of the beginning of a larger one. So an
  exported key is copied there whole. Nor a reference, which may be a wrapped
  key, nor what the plugin and the library of a vendor make of their own.
- **No core dumps**: the library turns them off when it starts. Swap is
  turned off by the unit. The memory is not locked (`mlockall`): with a
  limit too small it makes the plugin fail later, in the middle of a call.
- **A panic is told by its place and never by its text**, which may have the
  request in it. The call is answered `OutcomeUnknown`, as the gate of the
  server does with a plugin that is compiled in ([0017](0017-the-journal-and-the-gate.md)).
- The log has names of calls, sizes, times and kinds of error. Of the
  libraries below, warnings and errors alone. **A line that cannot be
  written is lost**, and the plugin goes on: a full disk must not end it in
  the middle of a creation. So does the server.

### 7. The system starts it, and in a laboratory the server may

**In production, systemd** ([`installation.md`](../installation.md#with-systemd)):
a user for the plugin and another for the server, and the group
`kmipkit-plugin` for the socket. The unit of the plugin has the name
`kmipkit-plugin.service` as an alias, which is the one the unit of the
server knows: enabling a second plugin fails.

- The server wants the plugin and does not require it: it is written to live
  through its falls.
- **The unit of the server does not start it again when it ends with an
  error.** It ends so when the plugin refuses its settings, and a wrong PIN
  that is tried again and again locks a token.
- `PrivateUsers=` cannot be used: the kernel would name each side to the
  other as the user 65534.
- No socket unit ([0030](0030-a-plugin-in-another-process.md), point 2).

**In a lab, `plugin.program`** says a program, and the server starts it as
its child. `kmipkit-server run` does not take it. What it cannot guarantee,
and the log and the guide say:

- It is the same user, so each can read the memory and the files of the
  other.
- If the plugin falls nobody starts it again.
- If the server is killed, the plugin stays.

### 8. The checker, through the process

`kmipkit-server check-plugin <file>` reads the block `plugin` of a file and
plays the checker of the contract over the socket, as the server would reach
it. It needs no PostgreSQL and no certificate. It is in the server because
the side that connects is.

### 9. No gRPC library, and the dependencies

A call here is one message each way: five bytes, the message and a status.
That is written by hand, in `frame.rs`, over `hyper`. It is less than what a
library would ask for around it, and gives three things: a request is
measured and counted before it is read, there are fewer buffers that nobody
erases, and a manufacturer has fewer dependencies. The other end is `tonic`, and speaks
with it in every test of the server.

| Crate | What it does here | Licence | In the build before |
|---|---|---|---|
| `hyper` 1, `server` and `http2` | HTTP/2 over a socket we accepted | MIT | Yes, as a client |
| `hyper-util` 0.1, `tokio` | Joins `hyper` and `tokio` | MIT | Yes |
| `http-body-util` 0.1 | The body of an answer and its status | MIT | Yes, through `tonic` |
| `tokio` 1, and now `signal` | The socket, who connects, the threads, the signals | MIT | Yes; `signal` brings `signal-hook-registry`, which came with `signal-hook` (0015) |
| `prost` 0.14 | Counts entries, and writes the messages of 0029 | Apache-2.0 | Yes |
| `rustix` 1, and now `fs` | The umask, the user, the core dumps | Apache-2.0 or MIT | Yes |
| `zeroize` 1 | Erases the buffers | Apache-2.0 or MIT | Yes |
| `log` 0.4 | The log | MIT or Apache-2.0 | Yes |

**No crate enters the build that was not in it**, and `deny.toml` does not
change. The example plugin takes `serde_json`, which was there too.

### 10. What is alike on both sides

`place.rs` looks at the path as `socket.rs` of `kmipkit-server-grpc` does,
and some lines are the same: `look`, `NOBODY`, the texts of the errors. **They
are not a copy of somebody else's AGPL code**: the project wrote both and
holds the rights to both, and gives these lines under Apache-2.0 in
`contract/` and under AGPL-3.0-only in `server/`. They are not shared: the check
of each side is its own, and does not depend on the package of the other.

## What was looked at and left

- **`tonic` on this side**: a larger tree for every manufacturer, and its
  buffers are not ours.
- **A socket given by systemd**: the server would see that root listens.
- **`chmod` after `bind`**: there is an instant in which others can connect.
- **A user name instead of a number**: it would be looked up in a service
  that may be on the network.
- **To refuse a second connection at once**: the server opens its second one
  while the plugin is still closing the first.
- **To cut a call at its deadline**: a thread cannot be cut, and a creation
  that is cut leaves a key nobody knows of.

## Consequences

- **A call that never returns keeps the plugin for itself**: when its
  connection ends no other is served, until the plugin is started again. The
  server says that its backend is down, and the log of the plugin why. The
  alternative is to serve the next one with a call of the last still going
  on.
- **Whoever is the user of the server can take the one place**, and leave
  the server without a plugin. That user can also read the keys.
- The checker and the tests of the server go through this library, and the
  OASIS cases and the battery are played twice in the continuous
  integration: with the software plugin compiled in, and in a process.
  [`conformance.md`](../conformance.md) is the same.
- **Linux first**, as 0030. On another Unix the core dumps are not turned
  off, and the log says so. It was not tried.
