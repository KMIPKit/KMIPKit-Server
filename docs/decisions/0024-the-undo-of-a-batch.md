# 0024. The undo of a batch

**Status:** Accepted · 2026-12-23. It replaces the row of *Undo* in
point 5 of [decision 0013](0013-what-the-door-answers-when-it-cannot-do-what-it-is-asked.md).

## Context

A request may say what to do when an item of its batch fails: *Continue*,
*Stop* or *Undo* (KMIP 2.0 and 2.1, section 9.6; KMIP 3.0, section
11.5). Of *Undo*: "If any operation in the request fails, then the
server SHALL undo all the previous operations." A server that undoes is
optional, and says so in *Query* (*Batch Undo Capability*); KMIP 3.0
adds: "If a server does not support the Undo capability and a client
sends this option in a request, the request should be rejected as not
supported". The test case BL-M-2 of the Baseline Server asks for it in
the three versions: an *Activate*, a *Check* and a *Check* that fails,
answered *Operation Undone*, *Operation Undone* and *Operation Failed*,
and then the object is read Pre-Active. Until now the server refused
every request with *Undo* (decision 0013).

The specification does not say what a server does with an operation
that cannot be undone. Many cannot. A key that was made was already
answered to nobody, but its identifier is in the journal and in the
audit trail; a key that was given (*Get*) is in the hands of the client;
a key that was destroyed is gone
([decision 0017](0017-the-journal-and-the-gate.md)); a state or an
attribute a backend keeps was changed in a system that has no way back
but another change, which may be refused, or cut.

## Decision

1. **What is of the catalogue alone can be undone, and nothing else.**
   An item can be undone if it changes nothing, or if all it changes is
   an object in the catalogue:

   | Can be undone | Operations |
   |---|---|
   | Always: they change nothing | *Query*, *Discover Versions*, *Get Attributes*, *Get Attribute List*, *Locate*, *Check* |
   | When the backend does not keep the state of its keys | *Activate*, *Revoke* |
   | When the backend keeps no attribute but *State* | *Add Attribute*, *Modify Attribute*, *Set Attribute*, *Adjust Attribute*, *Delete Attribute* |
   | Never | *Create*, *Register*, *Get*, *Destroy*, *Obliterate*, *Log*, *Interop* |

   It is asked of the operation and the backend, not of each object: the
   answer is known before anything is done.
2. **A request that could not be undone is refused before it starts.**
   With *Undo*, every item but the last has to be one that can be
   undone; otherwise every item is answered *Feature Not Supported* and
   nothing is performed, as KMIP 3.0 says of a server that does not
   undo. The last item is never undone: when it fails it has done
   nothing, and nothing follows it. So a batch may end with a *Create*
   or a *Destroy*.
3. **An item is undone by putting its object back as it was.** Each
   change of the catalogue (`Core::alter`) leaves the object as it was
   and as it left it. When an item fails, one transaction puts every
   object back, the last change first, each with a line in the audit
   trail (`undo: Activate`): all of it or nothing. The whole object
   comes back, its *Last Change Date* and its names too.
4. **The items before the failure are answered *Operation Undone*, with
   the payload they had**, as BL-M-2 expects. The item that failed is
   answered as it failed, and nothing after it is performed.
5. **An object that is not as the batch left it is not written over.**
   Another request may have changed it in between, or taken a name the
   batch had freed. Then nothing is undone: the items before the failure
   are answered *Success*, which is what they are, and the item that
   failed says in its *Result Message* `THE ITEMS BEFORE THIS ONE WERE
   NOT UNDONE`. The same if the catalogue fails while it undoes. The log
   has an error.
6. **The audit trail is not undone.** It keeps the lines of what was
   done and adds those of the undo. Nor is what an item that only reads
   answered.
7. ***Query* says whether a change can be undone**: *Batch Undo
   Capability* is true when the backend lets *Activate* or the changes
   of an attribute be undone (point 1), and false with a backend that
   keeps both, where only a batch that reads would be accepted.

## Consequences

- A server that stops between an item and the undo leaves the items
  done: the steps are in memory, not in the journal. The client gets no
  response, and reads the object to see. Writing the steps in the
  journal would undo them after a restart; nothing needs it yet.
- With the software plugin, which keeps no state and no attribute, every
  change of state and of attributes can be undone. With a backend that
  is a KMIP server or an HSM that keeps the state, none.
- A *Revoke* that compromised a key is undone like any other change of
  the catalogue: the client asked for all or nothing.
- BL-M-2 passes in the three versions.
