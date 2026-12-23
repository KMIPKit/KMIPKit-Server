# 0025. The formats of a key

**Status:** Accepted; [0033](0033-key-pairs-and-signatures.md) adds the keys on three curves · 2026-12-23. It takes into use the class 2 that
[decision 0016](0016-the-reference-and-the-master-key-of-the-software-plugin.md)
kept for a private key, and ends "the server converts nothing" of
[decision 0020](0020-an-object-in-two-parts-and-obliterate.md).

## Context

KMIP has several formats for one key (KMIP 2.1, section 11.25; KMIP 3.0,
section 11.28), and the contract has one for each class: a private key
is given to a plugin as its PKCS#8 in DER
([decision 0009](0009-the-contract-of-the-plugins.md)). A client
registers a private key in the format it has it in, and may ask for it
in another: *Get* gives a key in the format it was registered in, and
"any other format conversion MAY be supported by the server" (section
6.1.19).

The mandatory test cases of the first stage (the Baseline Server and the
two profiles of symmetric keys) register these and no others: an RSA
private key in *PKCS#1* (BL-M-7), in *PKCS#8* (BL-M-11) and as a
*Transparent RSA Private Key* (BL-M-9), a DSA private key as a
*Transparent DSA Private Key* (BL-M-13, which reads it back), and RSA
and DSA public keys. None uses a curve, nor a *Key Compression Type*.

The three versions say the same of all of it: the fields of *Get*, the
transparent structures (2.0 and 2.1, sections 3.4 to 3.12; 3.0, 3.5 to
3.13), the default format of each key (2.1, section 4.26, table 81; 3.0,
section 4.29) and the two result reasons, *Key Format Type Not
Supported* and *Key Compression Type Not Supported* (section 11.46).
KMIP 3.0 adds two formats, *PKCS#10* and *Seed Private Key*, which this
server does not take.

A private key is the most sensitive thing the server handles, and a
client writes it. So this decision is as much about what is refused as
about what is converted.

## Decision

1. **The server reads RSA and DSA keys, and OpenSSL does it.** One
   module (`core/material/keys.rs`) reads a key from each format into a
   key of OpenSSL and writes it from one. It parses no ASN.1 and computes
   no number of a key but with a function of OpenSSL.

   | Key | Formats, the default first |
   |---|---|
   | RSA private | *PKCS#1*, *PKCS#8*, *Transparent RSA Private Key* |
   | RSA public | *PKCS#1*, *X.509*, *Transparent RSA Public Key* |
   | DSA private | *Transparent DSA Private Key*, *PKCS#8* |
   | DSA public | *Transparent DSA Public Key*, *X.509* |

   A key is registered in any format of its row and given in any. A
   public key of another algorithm is kept as it came and given so, as
   before. A private key of another algorithm is not registered.
2. **A private key is kept as the PKCS#8 OpenSSL writes of it.** That is
   the format of the contract, and the backend has nothing else. What it
   does not hold does not come back: the attributes of a *PKCS#8* and
   the public key of its second version (RFC 5958), an encoding that is
   not DER, bytes after the key. "The same key" is the same numbers, and
   the tests say so for each format.
3. **A *Transparent RSA Private Key* needs both exponents and both
   primes.** Section 3.7 asks for the modulus and one of three sets of
   numbers. A PKCS#8 holds the `RSAPrivateKey` of RFC 8017, which has
   them all, and the missing ones cannot be found without factoring the
   modulus. The three values of the Chinese remainder theorem are
   computed when they are missing (RFC 8017, section 3.2), and a *Get*
   gives the eight numbers.
4. **What is not a key is refused before anything is kept.**
   - An RSA private key has two primes whose product is its modulus, and
     passes `RSA_check_key`. A key of three primes passes that check and
     is refused all the same: the transparent format has no place for
     the third.
   - A DSA key has parameters that make a group, as FIPS 186-4, section
     4.1, describes them: `p` and `q` prime, `q` a divisor of `p - 1`,
     `g` and the public number of order `q`, the private number between
     0 and `q`. The pairs of sizes of that section are not asked for:
     BL-M-13 has a key of 512 bits.
   - A public key in *PKCS#1* or *X.509* is read as one: a private key
     in its place is refused.
   - A number is positive: a Big Integer of KMIP has a sign (section
     10.1.2).
5. **The sizes are those a key costs little to check.** The check is
   the test of the primes (`BN_check_prime`: 64 rounds of Miller-Rabin,
   128 above 2048 bits), which a client makes the server run and which
   grows with the cube of the size. Measured: a prime of 2048 bits, 0.1
   seconds; of 3072, 0.65; of 4096, 1.5. So:

   | | Least | Most | Why |
   |---|---|---|---|
   | RSA, bits of the modulus | 512 | 8192 | Some 3 seconds for a key of 8192 bits. OpenSSL uses keys of up to 16384, which would take eight times that |
   | DSA, bits of `p` | 512 | 3072 | The largest of FIPS 186-4; under a second. BL-M-13 has one of 512 |
   | A key in DER | | 6 KiB | The PKCS#8 of the largest RSA key has some 4700 bytes. OpenSSL computes the public number of a DSA key while it reads its PKCS#8, with numbers of any size, before the server can look at them: 6 KiB of them took 1.4 seconds |
   | A number | | 1032 bytes | The largest modulus, and the padding of a Big Integer |

   The product of the two primes is checked before they are tested, so
   that no prime is longer than the modulus. With unequal primes of a
   modulus of 8192 bits the test would take some 12 seconds, by that
   cube: a client that may register can do that, and no more.
6. **The reasons are those of the operation.**

   | What | Reason |
   |---|---|
   | A material that is not a key of its format, numbers that make no key, a size out of point 5, a *Key Block* whose algorithm or length is not that of its key | *Invalid Field* |
   | An attribute of the request that is not what the key is | *Invalid Attribute Value* |
   | A key or a format this server does not register | *Feature Not Supported* |
   | A *Get* in a format the object is not given in | *Key Format Type Not Supported* |
   | A *Get* with a *Key Compression Type* | *Key Compression Type Not Supported*, unless the object is a public key whose *Key Block* says that one |

   *Register* has no *Key Format Type Not Supported* among its errors
   (section 6.1.43.1), and section 11.46 defines it of an object that
   exists: "the server is unable to provide it in the desired Key Format
   Type". The design gave it to everything that is not converted.
7. **What the server sets from the key agrees with the request.** The
   *Cryptographic Algorithm* and the *Cryptographic Length* are read in
   the key: the length of an RSA key is that of its modulus, and of a
   DSA key that of `p`. The request still has to say them (section
   6.1.43, table 293), in its *Key Block* or in its attributes, and what
   it says is compared (point 6). A private key comes back with both in
   its *Key Block*.
8. **The *Digest* is of the key as a *Get* gives it**, in the default
   format of the key and in the one it came in (sections 4.21 and 4.26).
   For a private key that came with what a PKCS#8 does not hold, it is
   not the digest of the bytes that came: those bytes are not kept, and
   a client that hashes what it gets finds the digest it reads.
9. **A *Get* decides its format before the backend is asked for the
   key.** A request in a format the object is not given in is refused
   and the key does not leave the backend. A key the backend does not
   give is answered as the contract says (*Not Extractable*), whatever
   the format.
10. **The two halves of a pair are not matched.** The specification
    asks for no check of a *Link* (section 4.31), and a *Register* sets
    none but that of a wrapped key. A client may register a private key
    and a public key that are no pair, and link them. The public half of
    a private key is not kept in the catalogue: the plugin says it
    (`KeyFacts::public_key`) when an operation needs it.
11. **Nothing of a private key stays in memory, as far as the server
    reaches.** Bytes are `kmipkit::Secret` from the moment OpenSSL gives
    them; a number OpenSSL would free without wiping (`BN_free`) is
    wiped when it is dropped; a key of OpenSSL wipes its own. No error
    has anything of the material, nor what OpenSSL said of it.
12. **The software plugin keeps a private key of RSA and of DSA**, as
    the class 2 of its record (decision 0016), sealed as any key. It
    checks that the PKCS#8 is of the algorithm and the length it is
    told, says its public key in X.509, and does nothing with the key
    yet.

## Consequences

- BL-M-7, 9, 11 and 13 pass in the three versions, and are played in
  continuous integration with the others.
- A key of RSA above 8192 bits, of DSA above 3072, or of three primes
  cannot be registered, though each is a key. Nobody has asked for one.
- A private key on a curve is not registered, and a public one is not
  converted nor compressed: no mandatory case of the first stage has
  one. It is the next format to add, in the same module.
- The fake backend keeps no private key and the checker makes none: the
  contract is closed. A private key is tried whole with the software
  plugin, through the program
  ([`contract-notes.md`](../contract-notes.md)).
- The program has OpenSSL among the dependencies of its tests, to make
  keys. It was in its build already, through the core.
- What the library and OpenSSL do with a key inside themselves (a
  buffer the encoder grows, a temporary of a computation) is theirs, and
  is not checked here.
