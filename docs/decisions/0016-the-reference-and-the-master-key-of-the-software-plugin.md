# 0016. The reference and the master key of the software plugin

**Status:** Accepted · 2026-12-22

## Context

The software plugin keeps keys with no HSM and no other server. The
contract lets a plugin keep a key inside its reference
(`Storage::InReference`): the server stores the reference in the
catalogue, and the plugin stores nothing. Then the key must be encrypted
before the server sees it, and the reference must be of no use on another
object. A reference is good for ever
([decision 0004](0004-the-trait-is-the-contract.md)), so its format is
decided once, with a version.

All cryptography is OpenSSL's, as in `kmipkit`
([decision 0006](0006-how-the-server-depends-on-kmipkit.md)).

## Decision

### The reference, format 1

| Bytes | What |
|---|---|
| 0 | The format: 1 |
| 1 to 4 | The number of the master key that sealed it, the high byte first |
| 5 to 16 | The nonce: 12 random bytes |
| 17 to the last 16 | The record, encrypted with AES-256-GCM under that master key |
| the last 16 | The tag of AES-256-GCM |

The additional data of AES-GCM is **the first five bytes, then the
identifier of the object**, as its UTF-8 bytes. So a reference opens only
for its object, and only with its format and its key number as they were
written. The identifier is last and nothing follows it, so two
identifiers cannot give the same additional data.

The record, before it is encrypted:

| Bytes | What |
|---|---|
| 0 | The class: 1 symmetric key, 3 secret data, 4 opaque object. 2 is kept for a private key |
| 1 | Flags: 1, the key may leave; 2, the key has an algorithm |
| 2 to 5 | The algorithm, as its KMIP number, the high byte first; zero if it has none |
| 6 to 9 | The size of the key in bits, the high byte first |
| 10 on | The material |

A reference has at most 64 KiB (the contract), so the material has at most
65493 bytes.

- **The tenant is not in the seal.** The identifier of an object is unique
  in the whole catalogue, in every tenant, and the contract gives the
  plugin the identifier with every call.
- **What a reference says is what was sealed**: the class, the size and
  whether the key may leave are inside the seal, and the plugin answers
  them from there. Nobody changes them without the master key.
- **A reference that is not format 1** is not of this plugin:
  `KeyNotFound`. A later format takes another first byte, and format 1
  keeps opening.
- **A test holds a reference of format 1 as text** and opens it. Another
  opens a new reference with OpenSSL alone, following the tables above.

### The master key

- 32 random bytes, for AES-256. In a file, as one line of 64 hexadecimal
  digits, so that `openssl rand -hex 32` makes one.
- **Only its owner may open the file**, the rule of the other secret
  files of the server. The file is opened once, and what is checked is
  what is read.
- **Opening the plugin never makes a master key.** A file that is missing
  is an error. The server cannot know that the catalogue is empty; a new
  key made in silence would open none of the keys already there. A key is
  made by the operator, or by `create_master_key_file`, which a command of
  the server will call: it never writes over a file.
- **Each master key has a number**, written in the settings and in every
  reference it seals. The settings name the keys that open references and
  the one that seals new ones. A number is never given to another key;
  the same key under two numbers is refused.
- The key is never in an error, in a log or in `Debug`, and it is erased
  from memory when the plugin closes.

### The nonce, and how much one master key seals

Each seal has a nonce of 96 bits of its own, from the random generator of
OpenSSL. **One master key seals at most 2^32 references**, counting keys
created, keys imported and references made again: the limit of NIST
SP 800-38D for a random nonce, where the chance that two seals share a
nonce is under one in 2^32. Two seals with the same nonce would show the
difference of two keys and let references be forged.

The plugin does not count its seals: it stores nothing, and a count that
starts again with each start would lie. The operator replaces the master
key before the limit. A key for each reference, derived from the master
key, would take the limit away; it would also be a construction of ours
on top of OpenSSL, and the plugin has none.

### Replacing the master key

1. The operator makes a new key file, adds it to the settings with a new
   number and names it as the one that seals. The old key stays in the
   settings.
2. New references are sealed with the new key. The old ones open.
3. `refresh_ref` answers a new reference for a key sealed with an older
   master key, and nothing for one sealed with the current one. The
   server writes the new reference in the catalogue.
4. When every key answers nothing, the operator takes the old key out of
   the settings.

A reference whose master key is not in the settings answers `Unavailable`:
the key is not gone, and it opens again when the key file comes back.

### What an attacker gets

| The attacker has | They get |
|---|---|
| A copy of the catalogue, and no master key | No key. For each key: which master key sealed it, the length of its material, and what the catalogue holds in the clear, which is the server's: its attributes, its owner, its digest |
| The master key file, and no catalogue | Nothing by itself. From then on, every copy of the catalogue sealed with that key, of any date, is open to them |
| Both | Every key of that copy, the ones destroyed after it was made too |
| The right to write the live catalogue, and no master key | No key directly. They cannot make a reference, nor move one to another object. They can put an older reference of the same object back, which holds the same key. They can remove a key. And they can change who owns an object or what it may do, which the seal does not cover: the server would then use or export the key for them |
| The memory of the server, or the user it runs as | Everything |

- **The digest of a key is in the catalogue in the clear**, because KMIP
  has that attribute. For a random key it says nothing. For a key or a
  password that can be guessed, it lets each guess be checked.
- **Replacing a master key that was copied does not close the old copies
  of the catalogue.** The keys themselves must be replaced.
- **Destroying an old master key file is the one way to erase destroyed
  keys from old backups**, and it closes those backups whole.

### Choices in the ciphers

- **ChaCha20.** OpenSSL takes 16 bytes: the counter, then the nonce. A
  nonce of 12 bytes (RFC 8439) goes after four zero bytes, and one of 8
  bytes (the first form of the cipher) after eight. The counter starts at
  zero. The OASIS cases `CS-BC-M-CHACHA20-1-30` to `4-30` fix both.
- **3DES and ECB** are done because the KMIP profiles ask for them. No
  setting turns them off and nothing turns them off in silence; the
  documentation of the plugin says what they are.
- **A failure to decrypt has one answer**: `CryptoFailure`, with the same
  words for a wrong tag, a wrong padding and a wrong length.
- **A reference that does not open for its object is `Denied`**, and the
  plugin cannot tell a reference of another object from one that was
  changed. Neither is a key that is gone.

### Dependencies

| Crate | Why | Licence | New in the build |
|---|---|---|---|
| [`openssl`](https://crates.io/crates/openssl) 0.10 | Every cipher, the seal, the random bytes and the digest | Apache-2.0 | No: `kmipkit`, the core and the catalogue use it |
| [`serde_json`](https://crates.io/crates/serde_json) 1 | The contract gives a plugin its settings as JSON text | MIT or Apache-2.0 | No: `kmipkit` uses it |
| [`zeroize`](https://crates.io/crates/zeroize) 1 | A buffer that OpenSSL writes key material into is erased when dropped. `kmipkit::Secret` erases too, and is made with it, but cannot be written into | Apache-2.0 or MIT | No: `kmipkit` uses it |

## Consequences

- The plugin has no state: nothing to back up but the master key files,
  and nothing to repair. A server with it is a PostgreSQL and a file.
- Every use of a key opens its reference: one AES-GCM of a few bytes.
- A key larger than 65493 bytes is refused (`NoSpace`).
- The plugin holds no private keys in this format. Class 2 of the record
  is kept for them.
  (No longer: with [decision 0025](0025-the-formats-of-a-key.md) it keeps
  RSA and DSA private keys, as class 2.)
- The memory is not locked: that needs a call the project's code cannot
  make without `unsafe`. The plugin does not check that the owner of the
  master key file is the user it runs as, like the server with its other
  secret files.
- The server must walk the catalogue with `refresh_ref` after a master key
  is replaced. The contract has no call that says "all of them are done":
  the server knows when every key has answered nothing.
