# 0061. A key that replaces another

**Status:** Accepted · 2026-12-26

## Context

*Re-key* makes a new symmetric key that takes the place of one the client has:
it has its attributes and its names, and each says the other in a link (KMIP
2.0, sections 6.1.42 and 6.1.43 for a pair; 2.1, 6.1.46 and 6.1.47; 3.0, 6.1.53
and 6.1.54). The three versions have the same tables of what is copied, what is
set and what is not, and the same reasons to refuse.

It is a creation, and the journal has those already
([decision 0017](0017-the-journal-and-the-gate.md)). What is new is that a
second object changes with it: a name has to leave the old key and arrive at the
new one, with nothing in between that a cut can leave.

The text is not clear in some places, and it does not say what to do in others.
No mandatory case of the OASIS profiles uses these operations.

## Decision

### How it is made

1. **It is a *Create*, or a *Create Key Pair*, and the old key changes in the
   transaction that saves the new one.** The backend is asked for a key with
   `create_key` or `create_key_pair`, and is told nothing of the old one: the
   plugin contract does not change, and a plugin that makes keys replaces them.
   So *Query* offers *Re-key* with *Create*, and *Re-key Key Pair* with *Create
   Key Pair*.
2. **One transaction** takes the names off the old object, gives it its link and
   its *Last Change Date*, saves the new object, writes a line of the audit
   trail for each and closes the row of the journal. A cut leaves all of it or
   nothing. If nothing, the new key is undone as any creation is.
3. **What was copied is looked at again in that transaction.** If the old key
   was destroyed, was replaced, or has other attributes than those that were
   copied, the new key is undone and the client is told *General Failure*: the
   object changed meanwhile, and it may ask again. That it was used or read
   meanwhile does not matter.
4. **If another operation has the old key** in the journal, the end waits for
   it, until the deadline of the request.
5. **It is not undone in a batch** with *Undo*, as no creation is
   ([decision 0024](0024-the-undo-of-a-batch.md)).

### What the new key has

6. **What the request says comes before what the old key has**, for an attribute
   with one value. Of one that may have several, *Name* among them, the new key
   has both, as in *Create Key Pair*. The test case TC-REKEY-1 of OASIS adds a
   name in this way. The length and the algorithm can be others.
7. **The dates** are those of the old key if there is no *Offset*, also when
   they have passed. So the new key of one that is *Deactivated* is born
   *Deactivated*, unless the request gives another *Deactivation Date*.
8. **With an *Offset*** the *Activation Date* is the *Initial Date* and the
   offset, and the others move as much as it did. An old key with no
   *Activation Date* gives nothing to count from: its other dates are copied as
   they are. An *Offset* and an *Activation Date* in one request are two answers
   to one question: *Invalid Field*. So is a date that does not fit.
9. **The count of the *Usage Limits* of the new key is its total. The old key
   keeps the count it has.** The table of *Re-key* says "the Count value in the
   existing key is set to the Total value". Read as it is written, it would give
   back to a key that is being retired all it had used, and that of the pair
   does not say it. It is read as the count of the new key.
10. **These are not copied:** the links, *Fresh*, the *Original Creation Date*,
    the *Random Number Generator*, the state and what a revocation left. The new
    key has its own. Vendor attributes are copied.
11. **The server sets three attributes of KMIP 2.1 and 3.0** "when object is
    rotated", and no client may give them: *Rotate Generation*, one more than
    that of the old key, *Rotate Latest*, true, and *Rotate Date*, now. The old
    key gets a *Rotate Latest* of false, and a *Rotate Generation* of 0 if it had
    none, as in the test case TC-REKEY-4. A key that was never replaced and
    replaced none has none of them.

### The old key

12. **Its state does not change**, and the backend is not told of anything. The
    standard does not deactivate it. Whoever wants that asks *Revoke*.
13. **It may be in any state but destroyed.** A key that was compromised is the
    first that has to be replaced.
14. **It is replaced once.** The standard has "only one such replacement object
    per Managed Object" (KMIP 2.1, section 11.28), and does not say how a second
    *Re-key* is answered. It is *Invalid Field*. A client that means it deletes
    the *Replacement Object Link* first, or replaces the new key.

### What is refused

15. **The reasons are those of the tables of these operations.** They have none
    for attributes, so what *Create* refuses with a reason such as *Non Unique
    Name Attribute* or *Attribute Read Only* is *Invalid Field* here, and an
    attribute the server does not keep is *Feature Not Supported*.
16. **A destroyed key** is *Key Value Not Present*; an object of another type,
    *Invalid Object Type*; one of another client, *Object Not Found*. A private
    key with no *Public Key Link* is *Invalid Field*: there is no pair.
17. **The rules of decision 0037 hold** for a backend that keeps *State*. An
    *Activation Date* that has come is taken to it. One that is to come, which
    an *Offset* larger than 0 makes, a *Deactivation Date* and a *Protect Stop
    Date* are *Feature Not Supported*, copied or asked for.
18. **The links between the old key and the new are of the server.** A request
    that gives one is *Invalid Field*.

### The permission

19. **`ReKey` and `ReKeyKeyPair`**, each by its name, and it is enough: `Create`
    is not needed with it, and does not bring it.

## Alternatives considered

- **A row of the journal of its own kind.** What is undone is a creation, with
  the same steps. It would be the same code twice.
- **To take the old key in the journal from the start**, so that nothing
  changes it while the backend works. It would stop the use of a key in service
  for as long as a slow device takes to make another, to avoid a refusal that is
  rare and tells the client to ask again.
- **To deactivate the old key.** Data encrypted with it could need a permission
  to be read, and the standard does not ask it.
- **To replace a key a second time and move the link.** The first replacement
  would say that it replaces a key that does not know it.

## Consequences

- A key in use is replaced with one request, and a client that looks for it by
  its name finds the new one from the moment it exists.
- With the KMIP bridge a key that has a *Deactivation Date* is not replaced
  unless a later contract can give a backend a date.
- Nothing replaces a key by itself: *Rotate Automatic*, *Rotate Interval*,
  *Rotate Name* and *Rotate Offset* are not kept.
- `tests/rekey.rs` has all of this in the three versions, with each write of
  the catalogue and each call to the backend cut in turn. `tests/bridge.rs`
  repeats the cuts with a KMIP server behind.
- The test cases of OASIS for these operations that need nothing else pass:
  TC-REKEY-1 in the three versions, and TC-REKEY-2 in 2.1 and 3.0. They were
  played by hand. The other ten need the *Rotate* attributes of a client, *Certify*
  or *Re-certify*.
