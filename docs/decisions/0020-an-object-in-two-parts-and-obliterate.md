# 0020. An object in two parts, and Obliterate

**Status:** Accepted · 2026-12-22

## Context

*Register* brings an object and *Get* gives it back (KMIP 2.1, sections
6.1.43 and 6.1.19). The keys are in one backend, behind the plugin, and
the plugin knows one format for each class of key: "symmetric keys,
secret data and opaque objects are their bytes and nothing else" (the
contract, `Material`). A client registers a key in one of the formats of
KMIP, and "the server SHALL be able to return the key during the Get
operation in the same format that was used when the key was registered".
A secret datum has a *Secret Data Type*, which is no attribute. A
certificate and a public key have nothing secret, and the design keeps
them in the catalogue.

The catalogue has a column for it, `public_part`: "what of it is public
and is kept here. Never anything secret". Nothing wrote it.

KMIP 3.0 has *Obliterate* (section 6.1.41): "this operation requests the
server to remove the Managed Object. All meta-data SHALL also be removed
from the server. Any attempt to reference an object with the Unique
Identifier SHALL return an Object Not Found error." And: "special
authentication and authorization SHOULD be enforced".

## Decision

### Two parts

1. **The secret goes to the plugin**, in the format of its class, with
   `import_key`, through the journal as a creation does (kind `import`):
   an import that is cut leaves no key and no object.
2. **The rest is the *shell*, and the catalogue keeps it** in
   `public_part`: the managed object as KMIP 2.1 writes it in TTLV, with
   its *Key Value* taken out (for an opaque object, with an empty value).
   What only KMIP 3.0 can write is kept as 3.0 writes it: the rule of the
   attributes ([decision 0018](0018-attributes-in-one-form-and-a-state-that-is-counted.md)).
3. **A certificate and a public key are their whole shell**, and no call
   to the backend is made for them: one transaction of the catalogue,
   with its audit line.
4. ***Get* opens the shell and pours the secret back in**, which it asks
   the plugin for with `export_key`. So the *Key Format Type*, the
   *Secret Data Type*, the *Opaque Data Type*, and the algorithm and the
   length a *Key Block* came with, are given back as they came.
5. *Create* writes the shell a *Register* of the same key would: a *Raw*
   *Key Block* with its algorithm and its length. *Get* has one way.
6. *Destroy* takes the shell away too. What a destroyed object keeps is
   its attributes.

### Nothing secret in the catalogue

The shell of an object with a secret is written from a copy that has no
*Key Value*: a test looks for the bytes of each kind of secret in what is
kept.

A public key is in the clear in the catalogue, so **what cannot be seen
to be public is not taken as one**. *PKCS#1* is the format of an RSA
public key and of an RSA private key alike: the bytes are opened with
OpenSSL, which the core already has, and must be a public key. The same
for *X.509*, which is a SubjectPublicKeyInfo. A *Transparent* public
format is public by its fields. A public key in *Raw* says nothing, and
is refused.

### The server converts nothing yet

A key is given in the format it was registered in. Any other *Key Format
Type* is answered *Key Format Type Not Supported*, which is what "any
other format conversion MAY be supported" permits. One exception costs
nothing: a symmetric key is given as *Raw* or as *Transparent Symmetric
Key* whichever it came in, the two being the same bytes. The formats of
keys, and the private keys, are the piece that follows.
(No longer: [decision 0025](0025-the-formats-of-a-key.md) registers
private keys and converts those of RSA and of DSA.)

### What the object says of itself

The attributes the server sets from the object (the algorithm and the
length of a *Key Block*, the *Key Format Type*, the *Opaque Data Type*,
the attributes of a certificate, the *Digest*) are read from it. The
test cases of the Baseline Server give some of them among the attributes
of the request as well (BL-M-10: *Certificate Type*), though the server
is who sets them. So: **an attribute the object gives may be in the
request with the same value, and with another value the request is
refused**, *Invalid Attribute Value*. Any other attribute follows the
rules of *Create*.

A certificate is opened with OpenSSL to read the parts of its names, its
length and how it is signed (sections 4.6, 4.8 and 4.22). The three
*X.509 Certificate* structures (4.61 to 4.63) are not set yet: they have
the alternative names of the certificate, each in DER, which is more of
a certificate than the core reads today.

### The Digest

The server computes it when the material passes through it, as section
3.5 of the design says, and does not use the one of the plugin then:
SHA-256 of the material in the format it came in, and, for a symmetric
key, in *Raw*, its default format (KMIP 2.1, sections 4.21 and 4.26). A
structure is hashed as the specification says, "on the TTLV-encoded Key
Material structure".

### Sensitive and Extractable

*Get* refuses an object whose *Extractable* is false with *Not
Extractable*, and one whose *Sensitive* is true with *Sensitive*:
"sensitive keys may not be retrieved unwrapped" (section 11.46), and
this server wraps nothing yet. Both are obeyed for every object, as the
test cases do (BL-M-12 has a sensitive public key). A destroyed object is
answered *Object Destroyed* (BL-M-8), which the list of errors of *Get*
does not have and section 11.46 defines.

### Obliterate

- **The key first, as a *Destroy***: the same row of the journal, the
  same call. Then, in the transaction that would say the object is
  destroyed, the object is deleted, with its attributes.
- **A row that is left open is a destruction** for the task, which does
  not know what the request wanted: the object is left destroyed, and the
  client, who was told it failed, asks again. An object with no key is
  removed in one transaction. The journal needs no new kind of row.
- **The audit trail is not deleted**, nor the rows of the journal: they
  say what the server did, and to which identifier. They name no
  attribute and no value.
- **Any state.** The specification names none, the errors of the
  operation do not have *Wrong Key Lifecycle State*, and its test case
  (BL-M-20-30) removes a key nobody destroyed.
- **Its own permission**, which is what every operation has in this
  server: a client may ask for the operations written for it and no
  other, so nobody has *Obliterate* who was not given it by name.
- Only KMIP 3.0 has it. A message of another version that names it is
  not a message of that version, and the door answers *Invalid Message*
  before any operation is looked at, as it does for every operation a
  version does not have.
- The identifier is not used again: the server makes them at random.

## Consequences

- A registered key costs one call to the backend and a *Get* another. A
  certificate and a public key cost none.
- The catalogue holds public keys and certificates in the clear, and the
  types and formats of everything. It holds no secret, sealed or not.
- A sensitive object cannot be read by anybody until the server wraps
  keys.
- With a backend that does not import, a *Register* of a key is answered
  *Operation Not Supported*, which is what the contract says of a call
  the plugin does not have. *Register* is still offered in *Query*: a
  certificate and a public key need no backend.
- The step of BL-M-20-30 that this server does not pass is its last: a
  *Get Attributes* of the obliterated object, which the case expects to
  be answered *Item Not Found* and the specification says is *Object Not
  Found*.
