# 0042. The endurance part of the checker

**Status:** Accepted · 2026-12-25

## Context

The first fourteen checks make one call after another, against a backend that
is there. What breaks a plugin in use is something else: calls that come
together, a client that leaves its long data half way, a device that is
turned off, a session that is not given back. The design asks for it
(section 12.2, piece 24), and [0040](0040-every-promise-has-a-check-or-a-reason.md)
left those promises with a reason and no check.

## Decision

1. **Five checks more, 15 to 19**: uses of one key at the same time, short
   deadlines, long data, a backend that goes away, and what grows.
2. **They are tried when the author gives them a time**, and are in every
   report: without it each is "not tried". The time is divided among the
   five. It is a measure and not a limit.
3. **Only a promise of the contract fails a plugin**, never a slow machine.
   What was slow or refused is a note, with its numbers. Late is five seconds
   after the deadline. Growth is memory, files or threads that are more after
   each round of calls, once a quarter of the time has passed; and, of
   memory, 1 MiB or more in all.
4. **The author gives what the checker cannot have**: a function that takes
   the backend away and brings it back (`Options::switch`), and the process
   of a plugin that runs in another (`Options::process`). Without them, check
   18 or 19 is "not tried".
5. **A refused call about another key leaves long data as it was.** Every
   error but `OutcomeUnknown` promises that nothing changed. The table our
   three plugins share ended the long data of a key when a call about
   another used its reference. It no longer does.
6. **The faults of this part are in a list of their own**,
   `Fault::ENDURANCE`: each needs the endurance part to be seen.

## Reasons

- **Why it is not always tried.** The fast part is run at each change. This
  one takes as long as it is given, and says more the longer it is.
- **Why memory needs two things to fail.** A cache that fills, or a memory
  allocator that keeps what it was given back, grows and then stops. Growth
  in each of eight rounds, after a time to be warm, does not stop.
- **Why calls over `max_concurrent`**, which the server never makes. A
  library that is called by one thread too many may lose a session for good.
  The contract promises nothing there, so a refusal is only counted.

## Alternatives rejected

- **A limit in calls a second.** It would say how the machine is.
- **To stop the process of the plugin.** The server does not start it again:
  the system does ([0031](0031-a-plugin-in-another-process-its-own-side.md)).
  The switch of the author may do it.

## Consequences

- A report has nineteen checks. Without a time the last five are "not tried",
  and the totals say so.
- `kmipkit-server check-plugin` has `--endurance <seconds>`. It has no switch:
  check 18 is tried from a test.
