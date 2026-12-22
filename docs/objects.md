# Objects, attributes and states

What the server keeps of an object, what a client may give and read, and
what state an object is in. The reasons are in
[decision 0018](decisions/0018-attributes-in-one-form-and-a-state-that-is-counted.md).
Where the attributes are kept is in [`catalogue.md`](catalogue.md).

Section numbers are those of the KMIP 2.1 specification unless another
version is named. The three versions give the same rules for these
attributes; where they differ, this page says so.

## The operations

| Operation | What it does | Versions |
|---|---|---|
| *Create* | A new symmetric key in the backend, with the attributes the client gives | 2.0, 2.1, 3.0 |
| *Get Attributes* | The attributes a client names, or all of them when it names none | 2.0, 2.1, 3.0 |
| *Activate* | A Pre-Active object becomes Active | 2.0, 2.1, 3.0 |
| *Revoke* | The object becomes Compromised, or Deactivated: see "The state" | 2.0, 2.1, 3.0 |
| *Destroy* | The key is gone from the backend; the object stays, Destroyed | 2.0, 2.1, 3.0 |

- In KMIP 2.x a request that names no object means the *ID Placeholder*:
  the object an earlier item of the same batch left (section 6.1).
- *Get Attributes* answers the attributes that have a value. One the
  object does not have is not in the answer, and if none of those named
  exists the answer is the *Unique Identifier* alone (section 6.1.20).
  Their order means nothing (KMIP Profiles 2.1, section 4.1.2).
- Each of them writes its line in the audit trail, with the object, also
  when it is refused.

## The attributes

"Client" means a client may give it in the request that makes the object.
"Server" means only the server sets it: a client that gives one is
refused.

| Attribute | Section | Set by | Values | Notes |
|---|---|---|---|---|
| Activation Date | 4.1 | Client | One | See "The state". Refused when the backend keeps *State* |
| Alternative Name | 4.2 | Client | Many | |
| Always Sensitive | 4.3 | Server | One | The first value of *Sensitive* |
| Comment | 4.9 | Client | One | |
| Compromise Date | 4.10 | Server | One | When a *Revoke* compromised it |
| Compromise Occurrence Date | 4.11 | Server | One | The one of the *Revoke*, or else the *Initial Date* |
| Contact Information | 4.12 | Client | One | |
| Cryptographic Algorithm | 4.13 | Client | One | Needed by *Create*. Kept as the backend says it made the key |
| Cryptographic Length | 4.15 | Client | One | The same |
| Cryptographic Parameters | 4.16 | Client | Many | Kept. No operation uses a key yet |
| Cryptographic Usage Mask | 4.17 | Client | One | Needed by *Create*, and given to the backend |
| Deactivation Date | 4.18 | Client | One | See "The state". Refused when the backend keeps *State* |
| Description | 4.19 | Client | One | |
| Destroy Date | 4.20 | Server | One | When *Destroy* succeeded |
| Digest | 4.21 | Server | Many | The one the backend gives. A backend that gives none leaves the object without it |
| Extractable | 4.23 | Client | One | True unless the client says no. False when the backend would not give the key |
| Fresh | 4.24 | Client | One | True unless the client says no |
| Initial Date | 4.25 | Server | One | When the object was made |
| Key Format Type | 4.26 | Server | One | *Raw* for a symmetric key |
| Key Value Location | 4.27 | Client | Many | |
| Last Change Date | 4.29 | Server | One | When it was made, and each time an operation changes it |
| Link | 4.31 | Client | Many | In KMIP 3.0, one attribute for each kind of link. The object it names is not looked for |
| Name | 4.32 | Client | Many | A structure in KMIP 2.x, a text in 3.0 |
| Never Extractable | 4.33 | Server | One | True if *Extractable* was false from the start |
| NIST Key Type | 4.34 | Client | Many | |
| Object Group | 4.35 | Client | Many | KMIP 2.0 and 2.1 only |
| Object Type | 4.36 | Server | One | |
| Original Creation Date | 4.38 | Server | One | The *Initial Date* of a key the server made |
| Process Start Date | 4.40 | Client | One | Kept. No operation uses a key yet |
| Protect Stop Date | 4.41 | Client | One | Kept. In KMIP 3.0 it moves the state. Refused when the backend keeps *State* |
| Protection Level | 4.42 | Client | One | |
| Protection Period | 4.43 | Client | One | |
| Quantum Safe | 4.45 | Client | One | |
| Revocation Reason | 4.47 | Server | One | The reason of the *Revoke*, with its message |
| Sensitive | 4.55 | Client | One | False unless the client says so |
| Short Unique Identifier | 4.56 | Server | One | The SHA-256 of the *Unique Identifier* |
| State | 4.57 | Server | One | See "The state" |
| Unique Identifier | 4.58 | Server | One | A random UUID |
| Usage Limits | 4.59 | Client | One | The count starts at the total, whatever the request says. Kept. No operation uses a key yet |
| Vendor Attribute | 4.60 | Client | Many | Any *Vendor Identification* of letters, digits, `_` and `.`, but `y`, which is the server's |

Any other attribute of the specification is answered *Unsupported
Attribute*, the rest of the Baseline Server among them: *Lease Time*,
*Protection Storage Mask*, *Random Number Generator*, *Key Value
Present*, the attributes of a certificate, the counters and the rotation
attributes of KMIP 3.0. They arrive with the operations that give them a
meaning.

| The request gives | The answer |
|---|---|
| An attribute the server does not keep | *Unsupported Attribute* |
| One only the server sets | *Attribute Read Only* |
| A second value of one that has one value | *Attribute Single Valued* |
| A value the catalogue cannot hold (a text with U+0000), a vendor attribute with a bad *Vendor Identification* or with no value, a *Name* of an unknown type | *Invalid Attribute Value* |

Nothing is made when a request is refused so.

## What each version is told

An attribute is kept once, in one form, and written in the version of
each request:

| Attribute | KMIP 2.0 and 2.1 | KMIP 3.0 |
|---|---|---|
| *Unique Identifier* | A text | An identifier |
| *Name* | A structure: value and type | A text. A name whose type is not *Uninterpreted Text String* is left out |
| A link | *Link*, with its type | *Public Key Link*, *Parent Link* and so on. A link by the name of its object is left out in 2.x |
| *Object Group* | As given | Left out |

What a version cannot write is left out of its answer and stays on the
object: a client of another version reads it.

## The state

An object is made Pre-Active. Its state changes by an operation, and by
itself when a date comes. The catalogue keeps the state the last operation
left, and the dates; the state a client is told is counted from them when
it asks (section 4.57; KMIP 2.0, section 4.50; KMIP 3.0, section 4.67).

| From | To | When |
|---|---|---|
| Pre-Active | Active | *Activate*: the *Activation Date* becomes the moment it is asked |
| Pre-Active | Active | The *Activation Date* has come. One that had already come when the object was made makes it Active at once, and stays as the client gave it |
| Active | Deactivated | The *Deactivation Date* has come |
| Active | Deactivated | In KMIP 2.x only: *Revoke* with a reason that is no compromise. The *Deactivation Date* becomes that moment |
| Active | Deactivated | In KMIP 3.0 only: the *Protect Stop Date* has come |
| Pre-Active, Active, Deactivated | Compromised | *Revoke* for a compromise: in KMIP 2.x, the reason *Key Compromise* or *CA Compromise*; in KMIP 3.0, any *Revoke* |
| Pre-Active, Deactivated | Destroyed | *Destroy* |
| Compromised | Destroyed Compromised | *Destroy* |
| Destroyed | Destroyed Compromised | *Revoke* for a compromise |

- "Only the transitions described above are permitted". Any other step
  is answered *Wrong Key Lifecycle State*: *Activate* of an object that
  is not Pre-Active, *Destroy* of an Active one (section 6.1.15), a
  *Revoke* that would deactivate an object that is not Active, a second
  compromise. *Destroy* of a destroyed object is answered *Object
  Destroyed* (section 11.46).
- **A client of KMIP 2.0 is told *Permission Denied*** where one of 2.1
  or 3.0 is told *Wrong Key Lifecycle State*: it is what the test cases
  of each version expect
  ([decision 0019](decisions/0019-a-change-of-state-and-the-backend.md)).
  The audit trail says *Wrong Key Lifecycle State* for all.
- A *Deactivation Date* does not move an object that was never Active.
- A key past its *Protect Stop Date* is Active for a client of KMIP 2.x
  and Deactivated for one of 3.0, and each is answered as its own
  specification says.
- **KMIP 3.0 does not deactivate with *Revoke***: every *Revoke* of 3.0
  compromises (section 6.1.51 of KMIP 3.0), and with no reason the reason
  is *Unspecified*. To deactivate, 3.0 has the operation *Deactivate*,
  which this server does not have yet.
- A compromise sets the *Compromise Date* and the *Compromise Occurrence
  Date*, which is the one of the request or else the *Initial Date*. In
  KMIP 2.x a request that gives that date with another reason is answered
  *Invalid Field* (section 6.1.44).
- Every change sets the *Last Change Date*.
- The column `state` of the catalogue is the state the last operation
  left, not always the one a client is told.

**A backend with states of its own.** A plugin that keeps *State* is told
of a change when an operation makes it, and nothing tells it that a date
has come. With such a plugin a request that gives an *Activation Date*, a
*Deactivation Date* or a *Protect Stop Date* is answered *Feature Not
Supported*. The software plugin keeps no state, and takes them.

Such a plugin is told of *Activate* and of *Revoke* through the journal:
[`journal.md`](journal.md), "A change of state", has what happens when
that is cut, and
[decision 0019](decisions/0019-a-change-of-state-and-the-backend.md) the
reasons. A compromise is written in the catalogue first, and the client
is answered, whatever the backend does.

## What it does not do yet

- No *Register* or *Get*, and no change of an attribute once the object
  is made.
- A *Name* is not checked to be unique in the server.
- The 3.0 transitions to Deactivated by a *Usage Limit* and by the
  operation *Deactivate*.
- No task takes a date to a backend that keeps *State*.
