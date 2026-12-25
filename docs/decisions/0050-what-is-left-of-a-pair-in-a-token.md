# 0050. What is left of a pair in a token

**Status:** Accepted · 2026-12-25

## Context

In a token a pair is two objects, a private one and a public one, with one
label and one `CKA_ID` ([decision 0035](0035-the-pkcs11-plugin.md), point 9).
PKCS#11 has no function that destroys both: what destroys a pair can be cut
between the two, by the device, by the power or by the process.

Point 9 says that, in a destruction, the private object goes first, and that
a repeat takes away the public one if it stayed. That holds for a *Destroy*:
the catalogue has the reference, and the journal repeats `destroy_key` with
it. It did not hold for **a creation that is undone**. The journal has no
reference then: it asks `find_key` for the keys with the label and destroys
what it finds ([`journal.md`](../journal.md)). `find_key` looked for private
and secret objects only. So with the private object gone and the public one
there, it found nothing, and the public object stayed in the token for ever,
with nobody to tell. The plugin itself made that cut: when it undid a pair it
had just made, it stopped at the first object it could not destroy.

An outside review found it (finding 7 of the review of the plugin).

## Decision

1. **The private object goes first, as before**, in `destroy_key` and when
   the plugin undoes a pair it has just made. It is the one with the secret:
   whatever cuts the destruction, the secret is gone at the earliest moment.
2. **Each of the two is tried, whatever happened to the other.** If one
   stays, the answer is `OutcomeUnknown`, and the journal looks.
3. **`find_key` also answers a public object that was left alone**: one with
   the label whose private object is not there. It answers it as the key it
   was of, with the reference the pair had, which is made of what both
   objects say: the kind of key, its size and the `CKA_ID`.
4. **`destroy_key` with that reference takes it away**, and answers
   `Destroyed::Now`: the private object is gone already, which is not an
   error, and the public one is destroyed.

What is left after a cut, and who finds it:

| Cut | What is left | A *Destroy* | A creation that is undone |
|---|---|---|---|
| Before the private object | Both | The journal repeats `destroy_key` with the reference of the catalogue | `find_key` finds the private object, and the journal destroys the pair |
| Between the two | The public object. No secret | The same repeat: the private object is gone, the public one is destroyed | `find_key` finds the public object (point 3), and the journal destroys it (point 4) |
| The public object is destroyed and the private one is not: only when the plugin undoes a pair, by point 2 | The private object | It does not happen | `find_key` finds the private object, and the journal destroys it |

## Consequences

- **A public object with the label of a new object refuses its creation**,
  `AlreadyExists`, as a key with that label does. The labels are identifiers
  the server makes at random.
- **`describe_key` of what point 3 answers is `KeyNotFound`**: there is no key.
  Its `KeyFacts` say what the public object says, and that it can be read.
- A private object whose public one is gone is a key as any other, to
  `find_key` and to `describe_key`. Of a key on a curve, and of an RSA key in
  a token that does not say the public exponent of a private object, the
  plugin cannot say the public key any more (`KeyFacts::public_key` is
  `None`): it was in the object that is gone.
- `list_keys` does not show a public object that was left alone: it lists
  keys.
- The contract does not change. `find_key` is what "the server uses after a
  creation whose outcome it does not know: it destroys every key the answer
  has".

## Alternatives

- **The public object first**, so that the private one is there while
  anything of the pair is, and `find_key` needs nothing new. The KMIP bridge
  does that ([decision 0036](0036-the-kmip-bridge.md), point 11), because in
  another KMIP server only the private key has the name. Here both objects
  have the label, so nothing forces the secret to wait for an object that
  holds none: a *Destroy* cut between the two would leave the private key
  alive.
- **To stop at the first object that is not destroyed**, as before. It left
  more in the token than it had to.
