# 0033. Key pairs and signatures

**Status:** Accepted · 2026-12-23. It extends
[0025](0025-the-formats-of-a-key.md): keys on three curves are read too.

## Context

Contract 0.2 has the calls ([decision 0032](0032-contract-0-2.md)). This is
what the core does with three of them, and what the software plugin has:
*Create Key Pair*, *Sign* and *Signature Verify* (KMIP 2.0, sections 6.1.9,
6.1.49 and 6.1.50; 2.1, sections 6.1.9, 6.1.55 and 6.1.56; 3.0, sections
6.1.11, 6.1.62 and 6.1.63). A section below is of KMIP 2.1 unless another
version is named.

The mandatory test cases that ask for them, in each of the three versions:

| Cases | What they ask |
|---|---|
| AKLC-M-1 to 3, *Asymmetric Key Lifecycle Server* | A pair of RSA of 2048 bits, its attributes, its links and its states |
| CS-AC-M-1 to 3, *Advanced Cryptographic Server* | RSA with PSS and SHA-256, to sign and to verify; and a signature verified with SHA-1, which must be *Invalid* and not an error |
| CS-AC-M-8 | The dates of the two keys |

No mandatory case, and no profile, asks for a curve, for Ed25519 or for an
algorithm after quantum computers. The curves are here because a key pair
made today is most often of ECDSA, and a server without it would send its
users to RSA alone.

## Decision

1. **What is signed with, and what is not.** The core holds a line that no
   plugin crosses, and each plugin has its list inside it.

   | | The core lets | The software plugin has |
   |---|---|---|
   | RSA, making a pair | Up to `key_pairs.rsa_max_bits`, 4096 | 2048, 3072 and 4096 bits |
   | RSA, signing | From 2048 bits | 2048 to 8192 bits; *PKCS1 v1.5* and *PSS* |
   | RSA, verifying | Any size | 1024 to 8192 bits |
   | ECDSA | P-256, P-384, P-521 | The three |
   | Hashes to sign | SHA-2 and SHA-3, of 224 bits or more | SHA-224, SHA-256, SHA-384, SHA-512 |
   | Hashes to verify | Those, and SHA-1 if the setting has it | Those, and SHA-1 |

   All the rest is *Unsupported Cryptographic Parameters*, in the three
   versions: MD5, Ed25519, DSA (which FIPS 186-5 withdrew for new
   signatures), secp256k1, P-224 and what KMIP 3.0 adds.
2. **SHA-1 is verified and never made.** NIST SP 800-131A Rev. 2, section 9,
   disallows it to sign and leaves it to verify as "legacy use"; section 3
   says the same of RSA below 2048 bits. To verify is a setting,
   `signatures.verify_sha1`, with that value by default. When it is `false`
   no backend is left to try SHA-1 for a mask of PSS that nobody said: the
   server says that of the data. To sign is not a setting:
   there is nothing in KMIP that asks for it, and the default of KMIP for
   the mask of PSS is overruled for the same reason (point 5).
3. **A pair is one key of the backend and two objects.** The row of the
   journal is of the private key, whose identifier is the label in the
   backend. The public key comes in the answer of the backend, and the core
   checks that it is of the algorithm, the size and the curve it asked for;
   it does not believe it. The two objects, their two lines and the end of
   the row are one transaction. **So there is no moment when one is there
   without the other**, in the catalogue, and the backend has one key to
   undo and not two. A backend that makes a pair and does not say its public
   key is wrong: its key is destroyed before the client is answered.
4. **The attributes of a pair are those the specification writes.** Those of
   each key come before the common ones, and are joined where an attribute
   has many values (section 6.1.9). What must be the same in both and is
   said of one, is of both. *Cryptographic Domain Parameters* are now an
   attribute like the algorithm: said when the object is made, and never
   added later. A client does not give the link between the two keys: it is
   the server that knows it.
5. **A signature is written for the plugin in one way**, whatever way the
   client wrote it (decision 0032). A hash and a padding have no default:
   section 6.1.55 says that the operation fails. PSS has defaults, in table
   59, and **this server departs from two of them to sign**: SHA-1 for the
   mask, and a salt of 64 bytes. FIPS 186-5, section 5.4, has the salt no
   longer than the hash. It takes the hash of the data and its length. To
   verify it guesses nothing: what is not said is left for the backend to
   find in the signature. CS-AC-M-2 has a signature made with other values
   than those defaults, does not say them, and expects *Valid*. A salt that
   does not fit in the key is refused by the core before any data is taken.
   So is a digest that has not the length of its hash, before the backend is
   called.
6. **The rules of a use are one.** *Sign* is held to the rule of what
   protects and *Signature Verify* to that of what processes
   ([decision 0028](0028-a-key-that-is-not-active.md)): the state, the
   dates, the special permission, the mask, the *Usage Limits*, the audit
   trail and the long data are the code of *Encrypt* and *Decrypt*, and not
   a copy of it.
7. **The public key is verified with by its value.** It is in the catalogue,
   and the backend is given it each time. So a public key that was
   registered verifies as one that was made does, and so does one whose
   private key was destroyed.
8. **A wrong signature is an answer.** *Success*, and *Validity Indicator*
   *Invalid* (section 6.1.56), also when it is not a signature at all.
9. **Keys on P-256, P-384 and P-521 are read and written**, private and
   public, in the formats of table 81 that are theirs: *Transparent EC
   Private Key* and *PKCS#8*; *Transparent EC Public Key* and *X.509*. A
   point must be on its curve and a private number in its range. A
   compressed point is taken, and given whole. The format *EC Private Key*
   and other curves are not registered as private keys; a public key of
   another curve is kept as it came, as before.
10. **`ECDSA` names the key `EC` where there is a key to look at**: in
    *Register* and in the parameters of a signature. *Create Key Pair* refuses
    it: the object would say another algorithm than the one asked. The OASIS
    cases call the key `EC`, and `ECDSA` what is done with it
    (TC-ECDSA-SIGN-DIGESTEDDATA-1).

## Reasons

- **The core holds its own line** because a plugin is written by somebody
  else, and a server that signs with SHA-1 because its plugin can would be
  the fault of the server.
- **A bound for the size of RSA** because the time grows steeply with it,
  each request may ask for one, and a call to a backend holds one of its
  places while it lasts. On the machine this was written on, OpenSSL made
  three keys of each size: 2048 bits took less than a tenth of a second,
  4096 up to half a second, and 8192 from 2 to 11 seconds.

## Alternatives rejected

- **Two calls to the backend**, one for each key. There would be a moment
  with one of them, and the journal would need a row of two steps.
- **The public key as an object of the backend.** It is not secret, and
  every plugin would have to keep it.
- **To take the defaults of KMIP for PSS.** A signature with a mask of SHA-1
  is refused by those who follow the current rules, and nothing would tell
  the client why.
- **To answer an error for a signature that cannot be read.** The case
  CS-AC-M-3 expects *Invalid*, and an error would say more than needed of
  why.

## Consequences

- A client that relies on the defaults of table 59 to verify elsewhere must
  say the mask and the salt when it signs.
- A pair whose *Private Key* is destroyed leaves the *Public Key*, with a
  link to an object that is destroyed.
- The software plugin keeps a private key on a curve as its PKCS#8, and
  reads the curve in it: the format of its references does not change.
