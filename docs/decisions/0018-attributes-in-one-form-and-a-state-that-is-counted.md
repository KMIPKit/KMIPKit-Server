# 0018. Attributes in one form, and a state that is counted

**Status:** Accepted · 2026-12-22

## Context

The server speaks KMIP 2.0, 2.1 and 3.0
([decision 0001](0001-scope-kmip-2-0-2-1-and-3-0-no-1-x.md)) over one
catalogue. An object made by a client of one version is read by a client
of another. Three attributes change shape between the versions: *Name* is
a structure in 2.x and a text in 3.0; *Unique Identifier* is a text in 2.x
and has a type of its own in 3.0; a link is one attribute *Link* with a
type in 2.x and one attribute for each kind of link in 3.0. A few
attributes exist in some versions only: *Object Group* is not in 3.0.

The state of an object changes by an operation, and also by itself, when
a date comes. The three versions do not agree on which dates.

Until now *Create* took three attributes and refused any other. This
record decides what the server keeps, in what form, what each version is
told, and what the state of an object is at a given time.
[`docs/objects.md`](../objects.md) describes the result.

## Decision

### One form

- **An attribute is one row of the catalogue for each of its values.**
  Its name is the one the specification gives its tag ("Activation
  Date"). Its value is the whole item, in TTLV, **as KMIP 2.1 writes
  it**. KMIP 2.1 is the version in the middle: what 2.0 has, it has in
  the same shape, and it has nearly all of what 3.0 has.
- **What only KMIP 3.0 can write is kept as 3.0 writes it.** Today that
  is a link that names its object by a name and not by its identifier.
  A row is read as 2.1 reads it and, when 2.1 cannot, as 3.0 does: the
  same order it is written in. An attribute is kept only if it reads back
  the same; otherwise the request is refused, *Invalid Attribute Value*.
- **A link is a *Link* of 2.1** whenever 2.1 has its type, whatever
  version brought it.
- **A vendor attribute** has the row `<Vendor Identification>:<Attribute
  Name>`. No name of the specification has a `:` and no *Vendor
  Identification* may have one (KMIP 2.1, section 4.60), so a vendor's
  row never takes the name of another.
- **Each row has what a search compares**: the text of a text, the number
  of a number, of a date, of an enumeration, of a mask or of a Boolean,
  and nothing for a structure or for bytes. A *Name* is searched by its
  value.
- ***Unique Identifier*, *Object Type* and *State* are not rows.** They
  are columns of the object, and one truth is enough.

### Each version in its own words

The core reads a row into the model of `kmipkit` and writes it in the
version of the request. `kmipkit` knows the shape of each attribute in
each version, so the server has no table of shapes of its own. **An
attribute the version of the request cannot write is left out of the
answer**: *Object Group* for a client of 3.0; a *Name* that is a URI for
one of 3.0, which has names of one type only; a link by name for one of
2.x. The object keeps it, and a client of another version reads it.

### What a client may give, and what the server sets

The server keeps the attributes of the Baseline Server (KMIP Profiles 2.1
and 3.0, section 5.1.2) that an object of this server can have today.
`docs/objects.md` has the list. The rules of each are those of its table
in section 4 of the specification, which the three versions give alike:

| The request gives | The answer |
|---|---|
| An attribute the server does not keep | *Unsupported Attribute* |
| One only the server sets ("Initially set by: Server") | *Attribute Read Only* |
| A second value of one that has one value | *Attribute Single Valued* |
| A value the catalogue cannot hold, or a vendor attribute with a bad *Vendor Identification* or with no value | *Invalid Attribute Value* |

Nothing is made when a request is refused so. **An attribute is never
accepted and then dropped, nor kept and then not obeyed.** That is why the
list is shorter than the profile: *Lease Time*, the rotation attributes
and the counters arrive with the operations that give them a meaning.

The server sets, on every new object: *Initial Date*, *Last Change Date*,
*Original Creation Date* when it made the key, *Extractable* (true unless
the client says no, and false when the backend would not give the key),
*Never Extractable*, *Sensitive* (false unless the client says so),
*Always Sensitive*, *Fresh*, *Key Format Type*, *Short Unique Identifier*
(the SHA-256 of the identifier, KMIP 2.1, section 4.56), and the *Digest*
if the backend gives one.

### The state is counted, not waited for

The catalogue keeps **the state the last operation left**. The state an
object has now is that one, moved by the dates that have come since. One
function says it (`state_at`), and every operation asks it:

| From | To | When | Version |
|---|---|---|---|
| Pre-Active | Active | "The Activation Date is reached" | 2.0 (4.50), 2.1 (4.57), 3.0 (4.67) |
| Active | Deactivated | "The object's Deactivation Date is reached" | The three |
| Active | Deactivated | "The object's Protect Stop Date is reached" | 3.0 alone |

- Nothing has to happen at the moment a date comes: no task, no change
  written late, and no object that is wrong between two passes of a task.
- **Where the versions differ, the state is that of the version of the
  request.** A key that is active and past its *Protect Stop Date* is
  Active for a client of 2.1 and Deactivated for one of 3.0, and *Destroy*
  answers each accordingly. The catalogue holds one fact, the dates; each
  document reads it its own way.
- "Only the transitions described above are permitted": a *Deactivation
  Date* does not move an object that was never Active.
- An *Activation Date* that has already come when the object is made
  needs nothing more: the state is Active from the first reading, and the
  date is "the value specified in the request".

### A backend with states of its own gets no date

A backend that keeps *State* (the contract, `Capabilities::keeps`) is
told of every change by `set_state`, when an operation makes it. Nothing
tells it that a date has come: that needs a task that looks for the dates
that are due and takes each to the backend through the journal. Until it
exists, **a request that gives an *Activation Date*, a *Deactivation Date*
or a *Protect Stop Date* to a server whose backend keeps *State* is
refused, *Feature Not Supported***, and nothing is made. With any other
backend the dates work whole. The software plugin keeps no state.

*Since [decision 0037](0037-a-key-that-is-born-active.md) an *Activation Date*
that has already come is taken to the backend when the key is made. The others
are refused as here.*

## Consequences

- An object made in one version is read in the other two, with its
  *Name* and its links, and a test holds it for each pair of versions.
- The column `state` of the catalogue is not always the state a client
  is told. Someone who reads the table reads the state the last operation
  left. *Locate* by *State* has to count the same way.
- A search by a link finds a *Link* by its row `Link`, whatever version
  asks.
- The 3.0 transitions to Deactivated by a *Usage Limit* and by the
  operation *Deactivate* are not here: the first arrives with the
  operations that use a key, the second is not of this stage.
- The clock of the server decides when a date has come, and what the
  dates it sets say. Several servers on one catalogue must agree on the
  time. The journal did not ask that of them: its times are the
  catalogue's.
