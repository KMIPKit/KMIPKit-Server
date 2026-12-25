# 0022. The attributes, one at a time

**Status:** Accepted · 2026-12-23

## Context

The Baseline Server of KMIP 2.0, 2.1 and 3.0 (KMIP Profiles, section
5.1.2) has the operations that read and change one attribute of an
object that exists: *Add Attribute*, *Modify Attribute*, *Delete
Attribute*, *Get Attribute List* and *Check*; the specification adds
*Set Attribute* and *Adjust Attribute* (KMIP 2.1, sections 6.1.2, 6.1.3,
6.1.7, 6.1.13, 6.1.21, 6.1.34 and 6.1.51). Until now an object had the
attributes it was made with
([decision 0018](0018-attributes-in-one-form-and-a-state-that-is-counted.md)).

Section 4 of each specification gives every attribute a table of rules:
who sets it first, whether the server and the client may change it,
whether a client may delete it, whether it may have several values. Each
operation has its own table of errors, and the same fault has a
different name in each: *Add Attribute* says *Read Only Attribute* and
*Attribute Single Valued*, *Modify Attribute* and *Delete Attribute* say
*Attribute Read Only*.

Section 4.32 says "Names SHALL be unique within a given key management
server", and *Non Unique Name Attribute* is among the errors of the
operations that give a name. Nothing checked it.

The test cases SKFF-M-9 to SKFF-M-12, SKLC-M-3, BL-M-3, 5, 6, 8, 10 and
12, and BL-M-14 of KMIP 3.0, are played against all of it.

## Decision

### The rules

1. **One table, taken from section 4 of the specification**, `RULES` in
   `core/attributes.rs`: for each attribute who gives it (a client at any
   time, a client in the request that makes the object and no later, or
   the server alone), whether it may have several values, when a client
   may change it (never, always, while the object is Pre-Active, or
   until its date arrives) and whether a client may delete it. The three
   versions give the same rules but for the two of point 3. A vendor
   attribute (section 4.60) may be given, repeated, changed and deleted.
2. **Each operation names a fault as its own table of errors names it**:

   | The fault | Add | Modify | Set | Adjust | Delete |
   |---|---|---|---|---|---|
   | The client may not set, change or delete it | Read Only Attribute | Attribute Read Only | Read Only Attribute | Read Only Attribute | Attribute Read Only |
   | An attribute this server does not keep | Invalid Attribute | Attribute Not Found | Feature Not Supported | Unsupported Attribute | Attribute Not Found |
   | A second value of an attribute that has one | Attribute Single Valued | | | | |
   | The attribute has several values | | | Multi Valued Attribute | Multi Valued Attribute | |
   | The object has no such attribute | | Attribute Not Found | | Item Not Found | Attribute Not Found |
   | It has it, but not that value | | Attribute Instance Not Found | | | Attribute Instance Not Found |
   | A name another object has | Non Unique Name Attribute | Non Unique Name Attribute | Non Unique Name Attribute | | |
   | The value cannot be adjusted so | | | | Invalid Data Type, Numeric Range | |

   *Set Attribute* has no reason for an attribute the server does not
   know: *Feature Not Supported* is the nearest one of its table.
   Whether the client may is looked at before whether the object has the
   attribute: the cases BL-M-10 modify a *State* and expect *Attribute
   Read Only*.
3. ***Extractable* goes from true to false, and *Sensitive* from false to
   true, and neither comes back**, in every version. KMIP 2.0 and 2.1
   say "Modifiable by client: Yes" and no more; KMIP 3.0 says which way.
   The other way would make *Never Extractable* and *Always Sensitive*
   lies, so the rule of 3.0 is the rule of this server.
4. **A date that moves the state is changed while the state allows it**
   (sections 4.1, 4.18, 4.40 and 4.41): *Activation Date* while the
   object is Pre-Active, *Deactivation Date* while it is Pre-Active or
   Active, *Process Start Date* and *Protect Stop Date* until they
   arrive. Otherwise the answer is *Wrong Key Lifecycle State*, which a
   client of KMIP 2.0 hears as *Permission Denied* as it hears every
   other (decision 0013): the cases SKLC-M-3 expect each. A date that is
   changed moves the state as a date that was given at the start does
   (decision 0018), and a backend that keeps the state of its keys gets
   no date this way either
   ([decision 0019](0019-a-change-of-state-and-the-backend.md)).
5. **An attribute is changed in any state otherwise**, a destroyed
   object too: its attributes are what is left of it, and the cases add
   attributes to a Compromised key.
6. **Every change sets the *Last Change Date*** and writes its line in
   the audit trail, in the transaction that saves it (`Core::alter`).
   The line names the operation and the object, and never a value.
7. ***Modify Attribute* with no *Current Attribute* changes the only
   value**, and is refused if there are several. *Delete Attribute* by a
   reference deletes every value; with a *Current Attribute*, that one.
   *Adjust Attribute* does what section 6.1.3 says for a number, a date,
   an interval and a truth value.

### What the server gives every object

8. ***Lease Time*** (section 4.30): 3600 seconds unless the configuration
   says another (`objects.lease_time_seconds`). The server grants no
   lease yet; the value is what a client reads, and what *Check* holds a
   *Lease Time* to.
9. ***Protection Storage Mask*** (section 4.44): for a key the backend
   keeps, what the plugin says of itself (`Capabilities::protection`);
   for an object the catalogue keeps whole, *Software*.
10. ***Random Number Generator*** (section 4.46) of a key the server
    makes: *Unspecified*, which is what the section asks for when the
    server does not know, because the contract has no way for a backend
    to say what made a key ([`contract-notes.md`](../contract-notes.md)).
    A *Create* that asks for another generator is refused: the server
    could not promise it. A client may say which generator made an object
    it registers, then or later with *Add Attribute*, and never again.
11. ***Object Class*** (KMIP 3.0, section 4.40): *User*, for every
    object. Only a client of 3.0 is told.

### Get Attribute List and Check

12. ***Get Attribute List* names each attribute once, in the order the
    test cases have them.** The specification gives no order, but the
    player compares the answer with the case in order. The cases of KMIP
    3.0 do not agree: SKFF-M-9-30 has *Object Class* third and
    SKFF-M-10, 11 and 12 have it after *Never Extractable*. The server
    answers the order of the three, and **SKFF-M-9-30 does not pass**
    until the player compares a list whose order means nothing as a set.
    That is a change in the player, of the repository of KMIPKit.
13. ***Check* answers what it was asked and no more** (section 6.1.7): a
    *Cryptographic Usage Mask* the object does not have whole is
    *Incompatible Cryptographic Usage Mask*, and *Illegal Object Type*
    for an object with none; a *Usage Limits Count* above what is left
    is *Usage Limit Exceeded*; a *Lease Time* above that of the object is
    *Permission Denied*. A check that fails has no payload, as the cases
    BL-M-12 expect, and empties the *ID Placeholder*.

### A name is of one object

14. **A *Name* is of one object of its tenant that is not destroyed**,
    whoever owns the objects. An object that is destroyed keeps its
    names as attributes and no longer holds them: without that a name
    could never be used again, and no test case could be played twice.
15. **The database decides, not a look before a write.** The table
    `names` has one row per name, with the SHA-256 of the text as its
    primary key together with the tenant, so a text of any length fits
    an index. The store writes the rows with the object, in the same
    transaction, and the constraint refuses the second: of two requests
    at once one commits and the other is answered *Non Unique Name
    Attribute*. `StoreError::NameTaken` is how the core hears it, and
    the battery of every `Store` asks for it. PostgreSQL may tell the
    loser of a conflict first, and of the name only when it tries again
    once the winner has finished: so a transaction that lost waits a
    moment before each new try, or it used up its tries in a few
    milliseconds and the client was told *General Failure* (seen once in
    continuous integration, and then at will on a slow database).
16. ***Create* and *Register* look first**, `Transaction::name_taken`, so
    that no key is made in the backend for an object that will not be
    kept. It is a look and no more: if another request takes the name in
    between, the write is refused, and the key is destroyed through the
    journal as for any object that is not saved.
17. **The rule says that a name exists.** A client that is refused learns
    that some object of the server has the name, one it may not see too.
    The specification asks for names unique in the server, and the rule
    cannot be kept without saying so. It learns nothing else of the
    object.
18. **A catalogue that already had two objects with one name** keeps the
    name for the older one (the third schema change, `0003_names.sql`).
    The newer keeps its attribute and does not hold the name. It is changed
    in everything else as any other, and holds the name from its next change
    after the older one is destroyed.

## Consequences

- A client needs each operation among its `operations`:
  `GetAttributeList`, `AddAttribute`, `ModifyAttribute`, `SetAttribute`,
  `AdjustAttribute`, `DeleteAttribute` and `Check`.
- A name costs one more row and one more index entry per object, and a
  change of any attribute of an object rewrites its names with the rest
  of its rows.
- An attribute a backend keeps itself (`Capabilities::keeps`) is changed
  there first, through the journal:
  [decision 0023](0023-an-attribute-the-backend-keeps.md).
- What it does not do: a link of KMIP 3.0 is deleted by its value and
  not by a reference to its kind; *Check* does not look at the state of
  the object, which the operations that use a key will; no lease is
  granted.
