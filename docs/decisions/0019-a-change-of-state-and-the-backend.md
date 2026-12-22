# 0019. A change of state, and the backend

**Status:** Accepted · 2026-12-22

## Context

*Activate* and *Revoke* change the state of an object. The table of
states is that of the attribute *State* (KMIP 2.0, section 4.50; 2.1,
section 4.57; 3.0, section 4.67), and "only the transitions described
above are permitted". The three versions do not revoke alike.

A backend may have states of its own for its keys: another KMIP server
does. The contract has `set_state` for it, declared with *State* in
`Capabilities::keeps`: "the server calls it before it changes the state
in its catalogue. If the backend refuses, the request of the client fails
and the catalogue does not change." The design adds one exception
(section 3.6): a *Revoke* for a compromise cuts the use of the key in the
catalogue at once, and the call to the backend stays in the journal until
it goes through.

The catalogue has a kind of row for it, `state`, which nothing opened or
settled ([decision 0017](0017-the-journal-and-the-gate.md)). The row has
no place for what the request asked.

## Decision

### What each operation does, by version

| Operation | Version | From | To | It sets |
|---|---|---|---|---|
| *Activate* (6.1.1) | The three | Pre-Active | Active | *Activation Date*: when it is asked, whatever date the object had |
| *Revoke*, reason *Key Compromise* or *CA Compromise* (2.0: 6.1.40; 2.1: 6.1.44) | 2.0, 2.1 | Pre-Active, Active, Deactivated | Compromised | *Compromise Date*: now. *Compromise Occurrence Date*: that of the request, or else the *Initial Date*. *Revocation Reason* |
| The same | 2.0, 2.1 | Destroyed | Destroyed Compromised | The same |
| *Revoke*, any other reason | 2.0, 2.1 | Active | Deactivated | *Deactivation Date*: now. *Revocation Reason* |
| *Revoke*, any reason or none (6.1.51) | 3.0 | As a compromise in 2.x | Compromised, Destroyed Compromised | As a compromise. With no reason, the reason is *Unspecified* |

- Every one sets the *Last Change Date*.
- Any other step is answered *Wrong Key Lifecycle State*, a destroyed
  object too: neither operation has *Object Destroyed* among its errors.
  *Destroy* has it, and answers it.
- **In KMIP 2.0 that answer is spoken *Permission Denied*.** The three
  specifications have both reasons among the errors of the operation
  (*Destroy*: section 6.1.15.1) and do not say which one a wrong state
  gets. Their test cases do. Every mandatory case of the 2.0 profile that
  meets a wrong state expects *Permission Denied* (SKLC-M-2-20,
  AKLC-M-2-20: *Destroy* of an active key; SKLC-M-3-20: *Modify
  Attribute*; CS-BC-M-14-20: *Encrypt*), and none of them expects *Wrong
  Key Lifecycle State*. The same cases of 2.1 and of 3.0 expect *Wrong
  Key Lifecycle State*. So the server finds one reason, which is what the
  audit trail has, and the door says it as the version of the request
  does. It is one rule for every operation, those to come too.
- In KMIP 2.x a *Compromise Occurrence Date* with a reason that is no
  compromise is answered *Invalid Field*: it "SHALL NOT be specified".
- The state an operation starts from is the one the object has now, dates
  counted ([decision 0018](0018-attributes-in-one-form-and-a-state-that-is-counted.md)).
- **KMIP 3.0 does not deactivate with *Revoke*.** It has an operation
  *Deactivate*, which is not of this stage. A client of 3.0 that revokes
  with the reason *Superseded* gets a compromised object, as its
  specification says, and one of 2.1 a deactivated one.

### Who is told first

**The catalogue alone** when the backend keeps no state, or the object
has no key in it (it is destroyed). One transaction: the change and its
audit line. It does not start while an operation of the journal has the
object.

**The backend first** for *Activate* and for the *Revoke* that
deactivates, when the backend keeps *State*: the three steps of the
journal, with `set_state` as the call. A refusal ends the row and changes
nothing. A row that is left open is settled by asking the backend
(`describe_key`, whose `kept` has its *State*): **the catalogue follows
the backend**. If the backend has moved one step of the table, the
catalogue writes it, with the date of that moment. If it has not, the
task looks again for as long as it looks for a key that was being
created, and then ends the row "failed". If it is anywhere else, the task
ends the row "failed", says so in the log, and changes nothing.

**The catalogue first** for a compromise: the state, the dates, the
reason, the audit line and the row are one transaction, the client is
answered "success", and then the backend is told. **The backend follows
the catalogue**: the task tells it, pass after pass, until it has heard.
It asks first, so a backend that heard and whose answer was lost is not
told twice. A backend that refuses for good ends the row "failed", with
an error in the log: the catalogue is the stricter of the two, and the
server obeys the catalogue.

The task tells the two orders apart by the catalogue: a row whose object
is Compromised is of the second. No row of the first order is opened on a
compromised object, and none changes the catalogue while it is open.

### What the backend is told of a compromise

`StateChange::Revoke` names the state by the reason, as KMIP 2.x does: "to
Compromised if the reason is a compromise, to Deactivated otherwise". A
*Revoke* of KMIP 3.0 with another reason compromises all the same. So
**the backend is told the reason *Key Compromise* whenever the catalogue
compromises with a reason that is not one**, and the reason the client
gave is the one the catalogue keeps and answers. Contract 0.1 is closed
([decision 0009](0009-contract-0-1-is-closed.md)): a contract that names
the state it wants is for its next version
([`contract-notes.md`](../contract-notes.md)).

## Consequences

- With the software plugin, which keeps no state, every change of state
  is one transaction of the catalogue.
- A client that is told a change of state failed may find it done a
  moment later, when nobody knew what the backend did and it had done
  it. The backend is the truth of a key it keeps.
- A *Revoke* that deactivated and that the task finishes has no
  *Revocation Reason*: the row has no place for it. It needs a column in
  the journal, which is a change of the schema for the first plugin that
  keeps *State*.
- A state changed in the backend behind the server is seen only if a row
  happens to be open on that key. Comparing the two, and reporting, is
  the report of the design, which is not written.
- After a compromise that the backend refused, the backend may refuse to
  destroy a key it still has as active. *Destroy* then answers its
  reason, and the object stays Compromised.
