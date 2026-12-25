# 0036. The KMIP bridge

**Status:** Accepted · 2026-12-25

## Context

A plugin that keeps the keys in another KMIP server: an ESKM, a Cosmian KMS,
or any that speaks KMIP 2.0 or 2.1. This server is a client of it. The spike
that [decision 0009](0009-contract-0-1-is-closed.md) names tried the contract
with two such servers ([`contract-notes.md`](../contract-notes.md)). This is
the plugin that is meant to stay, and the spike was deleted with it.

Two servers have the same key between them, and each has its own idea of it.
What is decided here is what somebody who uses it, or audits it, would ask
why.

## Decision

### Where it runs, and what with

1. **Compiled in.** It is Rust, in this repository, and it loads no library
   of a vendor: a process of its own would keep nothing apart that needs it.
   The PKCS#11 plugin is the other case
   ([decision 0035](0035-the-pkcs11-plugin.md), point 1).
2. **With the library `kmipkit`, as it is published**
   ([decision 0006](0006-how-the-server-depends-on-kmipkit.md)). What a server does in
   its own way is in the *profile* `kmipkit` has of it, which the setting
   `profile` names. What a profile cannot say is in the plugin, for the
   product the profile names and no other, in a note that starts with
   `INTEROP` and has the date, the server, the change, the reason and the
   section of the standard.
3. **KMIP 2.0 and 2.1.** In KMIP 3.0 *Revoke* always compromises, and
   *Deactivate* is an operation. Both servers it was meant for speak 2.1, so a
   path for 3.0 would be one that nobody could try.
4. **TLS with both certificates, always.** The certificate of the other server
   is checked, with its name, and the bridge shows one. There is no setting
   that turns any of it off, not even in a laboratory: a laboratory has its own
   authority. A `key_file` that others can open is refused.

### What it says it can do

5. **It asks, with *Query*.** What the other server does not list the bridge
   does not declare. Without *Get Attributes*, *Locate*, *Activate*, *Revoke*
   and *Destroy* it does not open: a key could not be found, watched and
   finished with. A server that lists no object types, as this one, is held to
   have those its operations make.
6. **An algorithm no *Query* says.** So the bridge declares each operation for
   any algorithm the contract has, and the other server refuses, when it is
   asked, what it does not have. The one exception is what a profile knows not
   to work: pairs on a curve in the ESKM.
7. **Its protection is *Off System*** and nothing more. How the other server
   keeps a key is for it to say, and KMIP has no answer that could be trusted
   to say it is hardware.

### A key

8. **The label is the *Name*.** The design proposed a vendor attribute. The
   spike tried both: Cosmian keeps a vendor attribute and *Locate* ignores it,
   so each key would have to be read. The *Name* is found by both. It is the
   identifier of the object in this server.
9. **A creation looks first.** Not every server refuses a second key with the
   same *Name*, though KMIP asks for it, so the bridge does a *Locate*. The
   *Create* follows, and then *Get Attributes*: **what was made is compared
   with what was asked for**, and if it is of another algorithm or size, or
   may leave when it must not, it is destroyed and the creation refused. If
   that fails, the answer is `OutcomeUnknown` and the journal destroys it.
10. **The reference has the *Unique Identifier***. That of a pair has the two
    and the public key itself, which is no secret and never changes: a
    signature is verified with no request more.
11. **A pair is two objects there and one key here.** To destroy it the public
    one goes first. If it is cut between the two, the private one still has the
    name, and the journal finds it and finishes. The other way, nothing would
    find the public one again. (In a token both have the label, so the PKCS#11
    plugin does it the other way.)
12. **An *Active* key is not destroyed.** The other server would refuse, and
    the bridge looks before it touches the public object. It does not revoke
    the key by itself to get rid of it: somebody made it *Active* there, and
    this server says so and stops.

### States

13. **The other server has the states too, and is told first**: *Activate* and
    *Revoke* there, and then the catalogue here. If it refuses, nothing changes
    here. The one exception is a compromise, which this catalogue writes first,
    and tells the other until it hears.
14. **A key is used if both say yes.** This server applies its rules, and the
    other one its own. Nothing here goes round a refusal there. Nobody copies
    the state from there to here when it changes there: the use of a key fails
    with the reason of the other server, and that is how it is seen.

### Signatures

15. **No signature is given that was not verified here**, with OpenSSL and the
    public key. Two servers were found to sign with another scheme, salt or
    hash than the ones they were asked for, and to say that all went well
    (the interoperability reports of KMIPKit). Then the client is told
    *Unsupported Cryptographic Parameters*. It takes no knowledge of which
    server does it.
16. **Long data is hashed here** and the digest is signed there. It is no
    secret, and the contract signs data, a digest and long data: this is one
    way for the last two. Verifying is done here too.

### What an error means

17. **`OutcomeUnknown` whenever a change was sent and its answer was not
    read**, and whenever a call that had already changed something fails. The
    bridge cannot tell a request that was lost from an answer that was.
    `Unavailable` is only for what was not sent, or changes nothing. Nothing is
    sent twice: what to repeat is for the journal.
18. **A refusal keeps its reason** where the contract has a kind for it, and is
    `Internal` where it does not. The text of the other server goes to the log
    and not to the client.
19. **While it opens, a certificate that is not the one is `BadSettings`** and a
    server that is not there is `Unavailable`. With TLS 1.3 a server refuses
    the certificate of a client after the handshake, and its alert can be lost
    with the connection. Then nobody can tell the two apart, and the message
    says both.

### Who asked

20. **The number of the request in the audit goes in the *Client Correlation
    Value*** of every request, so that one trail can be read against the other.
    The other server decides whether it keeps it.
21. **One certificate for all.** The other server sees this one, and not the
    client. Who may do what is decided here.

## What was thought of and left out

- **To look at the *Name* of a key each time it is used**, to be sure that a
  reference of the catalogue is of its object. It is a request more for each
  *Encrypt*. The PKCS#11 plugin does it, where it costs nothing. So here
  whoever can write the catalogue can make one object use the key of another
  ([`plugin-kmip.md`](../plugin-kmip.md#who-is-trusted-with-what)).
- **To take keys that the other server already had.** A key it did not make is
  listed, and is not an object of this server.
- **A cache of the attributes.** The other server is the one that knows.

## Dependencies

None is new. `kmipkit`, `openssl` and `serde_json` were in the build.

## Consequences

- An operation with a key costs a round trip to the other server, and a
  creation three at least.
- Without the other server no key can be used. What only the catalogue answers
  goes on.
- What this server can do depends on the other. The page
  [`conformance-kmip.md`](../conformance-kmip.md) is with Cosmian KMS 5.30.0.
