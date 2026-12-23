# 0028. A key that is not Active

**Status:** Accepted · 2026-12-23. It replaces point 4 of
[decision 0026](0026-encrypt-and-decrypt.md), and the last of its
alternatives.

## Context

Decision 0026 let only an *Active* key encrypt or decrypt. It said that the
server had no special permission to give, and left open whether it should.
The owner of the project decided it on 2026-12-23: the server follows the
standards of NIST, and what they leave open can be configured.

What the standards say, read in their text: NIST SP 800-57 Part 1 Revision 5
(May 2020), and the attribute *State* of KMIP (2.0, section 4.50; 2.1,
section 4.57; 3.0, section 4.67), whose words for these states are the same
in the three versions.

| State | NIST SP 800-57 Part 1 Rev. 5 | KMIP |
|---|---|---|
| Pre-Active | 7.1: not used to protect nor to process, but for proof of possession and key confirmation | "SHALL NOT be used for any cryptographic purpose" |
| Active | 7.2: protects, processes, or both. A symmetric key encrypts "during its originator-usage period" and decrypts "during its recipient-usage period" | Used as its *Cryptographic Usage Mask* and its dates allow |
| Deactivated | 7.4: "shall not be used to apply cryptographic protection but, in some cases, may be used to process cryptographically protected information" | "SHALL NOT be used for applying cryptographic protection". "SHOULD only be used to process ... under extraordinary circumstances and when special permission is granted" |
| Compromised | 7.5: "shall not be used to apply cryptographic protection". "In some cases" a symmetric key may process, "only under highly controlled conditions where the users of the information are fully aware of the possible consequences" | "SHALL NOT be used for applying cryptographic protection". "SHOULD only be used to process ... in a client that is trusted to use managed objects that have been compromised" |
| Destroyed | 7.6: "the key no longer exists" | "SHALL NOT be used for any cryptographic purpose" |

**The two do not see a *Deactivated* key alike.** For NIST a key that
encrypts data goes there when its originator-usage period ends (7.2,
transition 8), and decrypting with it until the recipient-usage period ends
is ordinary (5.3.5 and 7.4). For KMIP it is extraordinary. KMIP 2.x has the
two periods inside *Active*: *Protect Stop Date* ends the first,
*Process Start Date* begins the second, and *Deactivation Date* ends it.
KMIP 3.0 is nearer to NIST: the *Protect Stop Date* deactivates the key.

## Decision

1. **The rule is of protecting and of processing, not of each operation.**
   *Encrypt* protects and *Decrypt* processes. *Sign*, *MAC* and wrapping
   will protect, and *Signature Verify*, *MAC Verify* and unwrapping will
   process, when the server has them, with this same rule
   (`state_allows` in `core/crypt.rs`).
2. **Only an *Active* key protects.** No setting changes it.
3. **A *Deactivated* and a *Compromised* key process only for a client that
   has the special permission for that state.** They are two permissions,
   neither brings the other, and nobody has either unless it is written.
   Where the standards differ the stricter one is the default.
4. **A *Pre-Active* and a destroyed key never process.** Nor does a key that
   was compromised before it was ever *Active*: "The object SHALL be
   transitioned to the Active state prior to being used for any
   cryptographic purpose". It is known by its *Activation Date*, which is
   missing or later than its *Compromise Date*.
5. **The permission is of a client**, beside its `operations`:

   ```yaml
   clients:
     - name: app
       operations: [Decrypt]
       process_with_keys: [Deactivated]   # and Compromised, if it is to be
   ```

   KMIP grants the permission to somebody, and speaks of "a client that is
   trusted", so there is no switch for the whole server. The list has the
   names KMIP gives the states, as `operations` has those of the operations,
   and takes no other than the two. It brings no operation: the client needs
   `Decrypt` too.
6. **All the rest is checked as for an *Active* key**: whose the object is,
   the *Process Start Date*, the *Cryptographic Usage Mask*, the parameters,
   the tag.
7. **A use without its permission is refused as before**: *Wrong Key
   Lifecycle State*, and *Permission Denied* in KMIP 2.0, as the test case
   CS-BC-M-14 expects of a key that is not *Active*.
8. **The audit trail tells such a use apart in its outcome**:
   `success (Deactivated key)`, `failed: CryptographicFailure (Compromised
   key)`. It is there when the key was used, or was going to be, because of
   the permission. A refusal for the state is `failed:
   WrongKeyLifecycleState`, with nothing after it. The outcome is a text, so
   the schema of the catalogue does not change.
9. **Data in several requests is looked at in each.** A key that is revoked
   half way decrypts the rest for a client with the permission, and those
   lines of the audit trail say so. For another it is refused.
10. **An administration interface shows these same settings**, if there is
    one some day: the permission of each client for each of the two states,
    and no other rule. There is none today and none was built.

## Consequences

- **A key that is rotated is best left *Active* with a *Protect Stop
  Date*** in KMIP 2.x: it decrypts and no longer encrypts, with no
  permission. **In KMIP 3.0 that date deactivates the key**, so a client
  that speaks 3.0 needs the permission for *Deactivated* to go on
  decrypting, where one that speaks 2.x does not.
- **What the server cannot know is left to whoever gives the permission.**
  NIST lets a *Deactivated* key process "provided that the protection was
  applied during the key's originator-usage period", and "until the end of
  the recipient-usage period". The server does not know when the data was
  encrypted, and KMIP has no date for the end of the use of a *Deactivated*
  key. *Destroy* is that end.
- The permission is for all the keys of the client in that state, and lasts
  until the file is changed and the server started again. There is none for
  one key or for a time.
- **The permission is about what the server computes, and does not guard the
  key.** A client that may ask *Get* is given a key that is not
  *Sensitive* in any state but destroyed, and can decrypt with it by itself.
- **A backend that keeps *State* itself refuses all the same**: the contract
  says that it "uses a key only while it is Active", and has no way to tell
  it of a permission ([`contract-notes.md`](../contract-notes.md)). The
  software plugin keeps no state, so with it the permission is enough.
- Whoever looks in the audit trail for the uses that went well looks for an
  outcome that begins with `success`, and not for one that is `success`.

## Alternatives

- **One switch for the whole server.** It would give to every client what the
  standards give to one that is trusted.
- **One permission for the two states.** A key that was replaced and a key
  that somebody else has are not the same risk.
- **A *Deactivated* key that decrypts by default**, as section 7.4 of NIST
  allows and many servers do. It would be the permission that KMIP calls
  special, given to everyone.
- **A column in the audit trail.** The outcome is enough to find these lines,
  and a change of the schema is for something that is not.
- **A permission on each key**, as an attribute. The owner of the key would
  give it to itself.
