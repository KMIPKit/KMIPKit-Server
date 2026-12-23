# 0032. Contract 0.2: key pairs, signatures and MACs

**Status:** Accepted · 2026-12-23. It follows the rules of
[decision 0009](0009-contract-0-1-is-closed.md).

## Context

Contract 0.1 creates symmetric keys and encrypts. The mandatory OASIS cases
of two profiles need more: the *Asymmetric Key Lifecycle Server* creates RSA
key pairs, and the *Advanced Cryptographic Server* signs, verifies and makes
MACs. No backend can do either through 0.1.

What the three versions of KMIP say of these operations is the same but for
the names of the links and for the *Unique Identifier*, which 3.0 requires
(KMIP 2.1, section 6.1: tables 189 to 192 for *Create Key Pair*, 334 to 339
for *Sign* and *Signature Verify*, 259 to 264 for *MAC* and *MAC Verify*). So
one shape of each call is enough.

## Decision

1. **Five calls are added**: `create_key_pair`, `sign`, `verify`, `mac` and
   `verify_mac`. Each is optional, answers `NotSupported` until a plugin
   writes it, and has its own `Call` in the capabilities. Making and
   verifying are declared apart, because a token may do one and not the
   other.
2. **A pair is one key of the backend, the private one.** The answer is the
   `Created` of any key, with the public key in `KeyFacts::public_key`, where
   0.1 already had a place for it. Two references would be two things to
   undo when the server is cut half way, and a software plugin, a token and
   another KMIP server can all give one: the public half that a token stores
   is destroyed with the private one by the plugin.
3. **`verify` takes the public key by value**, and no reference. A public key
   that a client registered is in the catalogue and in no backend
   ([0020](0020-an-object-in-two-parts-and-obliterate.md)). The private key
   of a pair may be destroyed while its signatures are still verified.
4. **The server settles the parameters of a signature** before the call, and
   the contract says the one form a plugin sees. KMIP writes the same
   signature as a *Digital Signature Algorithm*, or as three fields, or
   leaves it in the attributes of the key. Each plugin would read them
   again, and not all alike.
5. **When verifying, what the client did not say is left out**, and the
   plugin takes what the signature has: the length of the salt of PSS, and a
   mask with the hash of the data or with SHA-1. The table of
   *Cryptographic Parameters* gives SHA-1 as the default of the mask (2.1,
   table 59), and the mandatory case CS-AC-M-2 has a signature with a mask of
   SHA-256 and does not say it. A signature proves its own parameters, so
   taking either forges nothing.
6. **A wrong signature or a wrong MAC is an answer**, `valid: Some(false)`:
   KMIP answers *Validity Indicator* `Invalid`, with success. An error means
   that the backend could not look.
7. **The signature on a curve is in DER**, as in the KMIP test cases
   (TC-ECDSA-SIGN-1) and in what OpenSSL gives.
8. **Data or digest, one of the two** (`ToSign`), and a digest is whole. KMIP
   has a field for each.
9. **`checked` looks at the shape of a piece and of its answer**, for `crypt`
   too: a plugin cannot be asked to verify with no signature, and an answer
   with neither a result nor a reference to go on is a defect that must not
   reach the core as a success.
10. **The minor number goes up, and the server speaks both.** 0.2 only adds,
    so a server of 0.2 greets a plugin process with 0.2 and 0.1, and tells
    it which was agreed in `Config::core`. A plugin of 0.2 lists 0.2 alone:
    it declares calls that a server of 0.1 cannot read, and a value that is
    not known is an error in the messages
    ([0029](0029-the-messages-of-grpc.md)). The two do not greet each other
    and both say why.
11. **`openssl` in the checker and in the fake backend.** A signature that is
    not a real one cannot be told right from wrong without the backend that
    made it, which is what the checker is for. It is not a new dependency:
    `kmipkit` has it, with the same version, and so does every plugin.
    `deny.toml` does not change.

12. **On both sides of the socket, `create_key_pair` is a call that changes
    something, and the other four change nothing.** So the process of a
    plugin never leaves a pair half made when it is told to stop
    ([0031](0031-a-plugin-in-another-process-its-own-side.md)). A piece of
    long data that is lost with its connection leaves no key, and the client
    begins again.
13. **The example plugin has none of the five**, and declares none. It has no
    cryptography, on purpose: what an author copies is the fake backend.

## What was noted against 0.1

[`contract-notes.md`](../contract-notes.md#contract-02) has every point, what
went in and what did not. Nine went in, all of them words, limits or
checks. A token to cancel a call and a deadline for `open` did not: they can
be added later, and no backend there is would use them. *Revoke* naming its state did not: it is not an addition.

## Alternatives

- **One call `use_key` with a kind.** `crypt` is one call for two directions,
  which share every field. These share only the step.
- **Two references for a pair.** See point 2.
- **`verify` by reference, with the public key imported first.** It needs an
  import, a class of key and a row of the journal for something that is not
  secret.
- **The server verifies by itself with OpenSSL.** It would work for every
  backend, and put cryptography in the core, which has none, and out of the
  device a client may have to use.
- **A plugin of 0.2 that also lists 0.1**, and declares less to an old
  server. It needs the version in `capabilities`, for servers that nobody
  has: nothing is released.

## Consequences

- A plugin written for 0.1 compiles with 0.2 and changes nothing.
- The core does not call them yet. *Create Key Pair*, *Sign* and *Signature
  Verify*, and then *MAC* and *MAC Verify*, come with the software plugin's
  side of each.
- A PKCS#11 plugin gives `r` and `s` one after the other and converts to DER,
  and holds a session for each long data in pieces.
