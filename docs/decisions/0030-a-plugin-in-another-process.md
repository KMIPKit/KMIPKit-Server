# 0030. A plugin in another process: the core's side

**Status:** Accepted · 2026-12-23

## Context

Decision [0029](0029-the-messages-of-grpc.md) wrote the contract as
messages. This is the piece that sends them: a backend of the core that
reaches a plugin in a process of its own, over a Unix socket. The
configuration chooses it in the place of a plugin that is compiled in. One
server still has one plugin ([0007](0007-one-server-one-plugin.md)).

The other side, a library for the author of a plugin and the units of
systemd, is the next piece. Contract 0.1 is closed and does not change.

## Decision

### 1. A package of its own

`server/kmipkit-server-grpc`, AGPL-3.0-only. It has a `Plugin` and a
`Backend` like any other, and the core does not know that there is a
process behind. `tokio` stays inside it: the core is synchronous
([0003](0003-a-synchronous-core-one-thread-per-connection.md)).

### 2. Only this machine

- **The setting is a path, and nothing else can be written there**: no
  address, no port, no abstract socket. No code of ours opens a network
  connection to a plugin, and the gRPC library is built without its
  transports.
- **The path is looked at before connecting.** Every folder from the root
  down belongs to root, to the user of the plugin or to that of the server,
  and nobody else can write in it, but for a folder as `/tmp`, where nobody
  can take away what is another's. The folder of the socket gives nothing
  to others and no writing to its group. The socket is of the user of the
  plugin and gives nothing to others.
- **No symbolic link is followed**, wherever it is in the path. The error
  asks for the path it leads to. This refuses `/var/run` where it is a
  link to `/run`: write `/run`.
- **Then the kernel says who listens** (`SO_PEERCRED`), before a byte is
  sent, and it must be the user of the configuration. That user is a
  number, `user_id`: a name would be looked up in a service that may be on
  the network. Root is refused, and so is 65534, which is what the kernel
  says of any user it cannot name.
- The kernel says who called `listen`, not who answers. With a socket unit
  of systemd that is root, so such a plugin is refused: **the plugin opens
  its own socket**.
- A plugin that runs as the user of the server is let in, with a warning:
  it is what a laboratory and the tests have, and nothing protects one from
  the other there.

**Linux first.** Another Unix has another call for the peer (macOS and the
BSD have `getpeereid`, which `tokio` uses) and another way to have no core
dumps. Windows has neither these owners and modes nor `SO_PEERCRED`: it
would be a named pipe with an access list, and other code. Only Linux was
tried.

### 3. Every connection begins the same way

Connect, look at who it is, `Greet`, `agree`, the name of the plugin,
`Close`, `Open`, `Capabilities`. `Close` is there because a plugin that did
not fall may have its backend open for a connection that is no more. The
name must be the one of the configuration, which is the one the catalogue
was made with. On a new connection the capabilities must be the first ones:
the core read them when it started. Only the libraries the plugin has
loaded may be others.

The server greets the plugin before it opens the catalogue. So a wrong name
makes no catalogue. The backend is opened after, as before.

### 4. What no answer means

| What happened | A call that changes something | Any other |
|---|---|---|
| Nothing was sent: there is no connection, the deadline had passed | `Unavailable` | `Unavailable` |
| The request is larger than the plugin takes: it is not sent | `NoSpace` | `NoSpace` |
| No answer by the deadline of the core; the connection was cut; an answer that cannot be read, is too large, has too many entries or is of another call; an error of gRPC | `OutcomeUnknown`, and the connection is not used again | `Unavailable` |

**`Unavailable` and not `Internal`** for a call that changes nothing, which
is what 0029 supposed. The journal reads the backend to settle what is
open, and takes `Internal` as the last word of the backend: it would end
the row for good because a connection was cut while it looked. And the kind
is true: "the backend cannot be reached or did not answer in time, and
nothing changed".

A call that changes nothing and has no answer leaves the connection as it
is, unless it was cut: one client that asks for something slow does not
take the plugin from the others.

**A server with too much to do is not a plugin that is lost.** A call that
waited for its place and has less than a tenth of its time left is not
sent: it is `NoSpace` (0017 sent it until its deadline). `health` has the whole of its time from the moment it
has its place. With no place, or no time to ask, the backend is degraded and
not down. And a request that waited for its object has the whole time of a
call when it calls.

Some answers can be read and are not answers to what was asked: random
bytes of another length, more keys than the page asked for, and **a key
with another label from `find_key`**. The journal destroys what `find_key`
answers, so this one matters. They are answers that cannot be read.

### 5. A connection that is lost

It is lost when it is cut, when `health` has no answer, and when a call
that changes something has none, though the socket is open. Then nothing
more is sent on it. The calls of others that were on it end first, each by its
own deadline, because one that is slow does not spoil them. Then the socket is
shut, though the plugin has stopped reading: what was left to send is not sent
later. What comes after is made
by `health` and nothing else, which the task of the core asks:

1. The first `health` says the backend is down, and does not connect. So
   the gate closes **before** there is another connection.
2. A later one connects, once the calls that were on the old connection
   have ended. If it cannot, or if the new connection is lost within 30
   seconds, the next waits: 1 second, then twice as long each time up to 30,
   less up to a half by chance.
3. The core settles the journal, and then opens the gate.

No call is sent twice. A plugin that answers `BadSettings` to the `Open`
of a new connection is **not asked again until the server starts again**: a
wrong PIN that is tried every few seconds locks a token.

Long data that was half way is lost. The reference of each has the number
of its connection in front, so that one of before is refused here. A plugin
that starts again may give the same references again, and one client would
go on with the data of another. The client is answered *Invalid Correlation
Value*, as when the server restarts ([0026](0026-encrypt-and-decrypt.md)).

### 6. The journal before the backend is used again

[0017](0017-the-journal-and-the-gate.md) already closed the gate until the
pass of the task. With a connection that comes back in a second, "the pass"
was not enough:

- A row a request leaves to the task is due at once. It was due 5 seconds
  later, and the pass that opened the gate did not see it.
- The pass that finds the backend back waits for the requests that were
  under way, whose rows are still theirs.
- The gate stays closed if the journal cannot be read, if there are more
  rows than one pass takes, if the backend falls again while they are
  settled, or if a row is still due after the pass: the catalogue failed, or
  a request had the object.
- While the gate is closed, a row that could not be settled is due again at
  once, **for its first three attempts**. After them it waits as any other,
  longer each time, and the gate opens without it: the plugin may be
  falling because of that very row.

**What does not keep it closed:** a creation whose key is not in the backend
yet. The task looks for it for 300 seconds more, and the server would be
stopped all that time for a key that most likely was never made. So a
backend is used again when all that is due has been looked at, and not when
everything has an end. Nor does a row that cannot be settled, after its
three attempts: one bad key would stop the server for ever. When its time
comes the plugin may fall again, and the server is without it for some
seconds, less and less often: up to 64 times the interval of the task.

### 7. What an answer may cost

- Its size: `largest_message(max_message_bytes)` for the three calls whose
  answer has data (`export_key`, `crypt`, `random`), and the 4 MiB of a
  message without data for the rest. A larger one is refused by its header.
- **Its entries: 65536 in all its lists.** An empty key of a page is 2
  bytes in a message and some 184 in memory, so 4 MiB of a broken plugin
  took 400 MB. `bounded`, in `kmipkit-plugin-grpc`, counts them over the
  bytes, before anything is read. A test takes the lists from the `.proto`,
  so one that is added and not counted fails it. A page of 1000
  keys may have sixty entries in each.
- Its texts: the detail of an error, a name, a reason. They go to the log
  as one line of 500 characters at most, with no control characters.

### 8. Secrets

- **Erased:** the messages of 0029, which hold what is secret in a `Secret`.
- **Not erased:** the bytes of each message in the buffers of `tonic`,
  `h2` and `tokio`, on their way out and in, and those of the kernel. No
  setting of those libraries does it.
- So **the server has no core dumps**, whatever its plugin:
  `prctl(PR_SET_DUMPABLE, 0)` when it starts. It also keeps another process
  of the same user from reading its memory. Swap is of the machine:
  [`installation.md`](../installation.md) says how to turn it off for the
  service.
- The log has names of calls, sizes, times and kinds of error. Never what
  is in a message.

### 9. The dependencies

| Crate | What it does here | Licence |
|---|---|---|
| [`tonic`](https://crates.io/crates/tonic) 0.14, without its default features | gRPC over a connection: the frame, the status, the largest size. No transport, no TLS, no compression, no server | MIT |
| [`hyper`](https://crates.io/crates/hyper) 1, `client` and `http2` | HTTP/2 over the socket we opened | MIT |
| [`hyper-util`](https://crates.io/crates/hyper-util) 0.1, `tokio` | Joins `hyper` and `tokio` | MIT |
| [`tokio`](https://crates.io/crates/tokio) 1, `net`, `time`, `rt-multi-thread` | The socket, who is at its end, the deadlines. In the build already, through `postgres` | MIT |
| [`tower-service`](https://crates.io/crates/tower-service) 0.3 | The one trait `tonic` asks the connection for | MIT |
| [`rustix`](https://crates.io/crates/rustix) 1, `process` | The user of the server, and no core dumps, with no `unsafe` of ours | Apache-2.0 or MIT |
| [`http-body-util`](https://crates.io/crates/http-body-util) 0.1 | Only in the tests: the answers of their plugin | MIT |

With them come `h2`, `http`, `tracing` and some fifteen small crates. All
are from crates.io, under licences `deny.toml` already has.

**`tokio` cannot leave out its TCP**: `net` has both. Nothing here calls
it.

**The channel of `tonic` is not used**, though it is its usual way: it
brings the code for TCP, and it connects again by itself, without the
greeting and without the journal.

## What was looked at and left

- **Following a link after checking where it goes**: between the check and
  the connection it can change. A path with no link in folders nobody else
  can write to cannot.
- **Trying again a call that was cut, when it changes nothing**: a client
  does it better, and it knows whether it still wants it.
- **Connecting at the first call**: a call would then reach a backend whose
  journal has not been settled.
- **Several connections**: HTTP/2 has many calls in one.
- **A secret both sides know, besides the user**: whoever can be that user
  can read the secret too.

## Consequences

- **What cannot be seen:** a plugin that answers a call with the right
  answer of another call of the same kind. An answer has nothing that says
  which key it is of, but for `find_key`. HTTP/2 joins each answer to its
  request, so it takes a defect in the plugin; a plugin compiled in could
  have it too ([`contract-notes.md`](../contract-notes.md)).
- **A plugin that hangs is found by its `health`**, which is asked every
  `journal.interval_seconds` and may take the whole of
  `plugin.timeout_seconds`, and as long again to have a place if all are
  taken. Until then each request waits its own time.
- **Back within some seconds.** The task looks every
  `journal.interval_seconds`, and the server is well again one or two of its
  passes after the plugin is, and up to 30 seconds more if it was away for
  long.
- **The checker passes through the socket**, and so do the OASIS cases and
  the battery of KMIPKit, with the software plugin in a process of its own:
  [`conformance.md`](../conformance.md) comes out the same.
  [`CONTRIBUTING.md`](../../CONTRIBUTING.md) says how. The continuous
  integration plays them with the plugin compiled in, and has the tests of
  the socket.
- The plugin process of the tests is the smallest there can be, and is not
  for the author of a plugin.
