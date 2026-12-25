# 0026. Encrypt and Decrypt

**Status:** Accepted · 2026-12-23. Point 4, and the last alternative, are
replaced by [decision 0028](0028-a-key-that-is-not-active.md).

## Context

*Encrypt* and *Decrypt* (KMIP 2.0 and 2.1, sections 6.1.17 and 6.1.11;
3.0, sections 6.1.23 and 6.1.16) are the first operations in which the
server computes with a key on data that is not its own. The contract has
one call for both (`crypt`), and the software plugin has had its ciphers
since it was written
([decision 0016](0016-the-reference-and-the-master-key-of-the-software-plugin.md)).
What was missing is what a backend cannot know: whose the key is, whether
it may be used now, whose the data in several requests is, and what of it
must not be given yet.

The mandatory test cases of the profile *Symmetric Key Cryptographic
Services* (CS-BC-M, 21 in KMIP 2.0, 21 in 2.1 and 22 in 3.0) ask for AES in
ECB, CBC and GCM, with and without PKCS5 padding, ChaCha20 and
ChaCha20-Poly1305; for the parameters of the request and those of the key;
for a random IV; for *Usage Limits*; for dates; and for GCM in two
requests.

## Decision

1. **The backend computes, and the key never comes to the core.** There is
   one way to use a key: `gate.call(.., backend.crypt(..))` with its
   reference. No lock is held and no transaction is open meanwhile, so
   uses of one key run at the same time, as many as the backend takes.
2. **What is offered is what the backend declares.** *Encrypt*, *Decrypt*
   and the *Streaming Capability* are in *Query* if the plugin declares
   the call, and are not otherwise. A cipher the backend lacks is
   *Unsupported Cryptographic Parameters*, and parameters that cannot be
   are *Bad Cryptographic Parameters*. The core has no list of ciphers.
   Today that means:

   | Offered (software plugin) | Why |
   |---|---|
   | AES in CBC and GCM, ChaCha20, ChaCha20-Poly1305 | The cases ask for them |
   | **AES in ECB** | Nine mandatory cases of each version ask for it. It is weak: equal blocks of data give equal blocks. It is done when a request, or the attribute of the key, names it, and never by default |
   | 3DES in ECB and CBC | It was in the plugin. The test case TC-STREAM-ENC-2 asks for it |

   CTR, CFB, OFB, XTS, CCM and the key wrapping modes are in no case, and
   the plugin refuses them.
3. **The *Cryptographic Parameters* are those of the request, whole, or
   else the first of the key.** The two are not mixed: a request that
   names a mode and no padding asks for none, whatever the key says.
4. **A key is used while it is Active, and never otherwise.** The
   specification forbids to protect with a *Deactivated* or *Compromised*
   key, and says that it "SHOULD only be used" to decrypt "under
   extraordinary circumstances and when special permission is granted"
   (KMIP 2.1, section 4.57). This server has no such permission to grant,
   so it refuses. A key that should decrypt and no longer encrypt is given
   a *Protect Stop Date*, in KMIP 2.x; in KMIP 3.0 that date deactivates
   the key (section 4.67), and it decrypts no more. Before its *Process
   Start Date* a key does not decrypt.
5. **The order of the checks is: the object is the client's, its type, its
   state and dates, its mask, its key.** The first that fails is the
   answer. All are made again for every request of long data, so a key
   that is revoked half way is not used for the rest.
6. ***Usage Limits* are taken before the backend is called**, as section
   6.1.17 says, in a transaction of their own, and are not given back if
   the encryption then fails, unless the batch that holds it is undone
   ([decision 0024](0024-the-undo-of-a-batch.md)): the client has no output
   then. A key that has none has no such transaction.
   The unit *Byte* counts the bytes of the data, before any padding;
   *Object* counts one for each *Encrypt*, however many requests its data
   comes in. Only *Encrypt* takes any. With none left the answer is
   *Permission Denied*, which the text of the section and the cases CS-BC-M-7
   ask for, and not *Usage Limit Exceeded*, which its table also has. Once
   some are taken a client neither changes nor deletes the attribute
   (section 4.59).
7. **Three answers are the core's before the backend is asked**, because
   the test cases of the three versions expect a reason that the
   specification does not give for that:

   | Request | Answer | Cases | The specification has |
   |---|---|---|---|
   | *Decrypt* with no IV, in a mode that takes one | *Invalid Message* | CS-BC-M-11, 12 and 13 | *Missing Initialization Vector* |
   | A *Tag Length* that is not 12 to 16 bytes | *General Failure* | CS-BC-M-GCM-1 and 2, CHACHA20POLY1305-1 | *Bad Cryptographic Parameters* |
   | *Decrypt* with no tag, in a mode that has one | *Invalid Message* | None: as with the IV | Nothing |

   The tags are those NIST SP 800-38D allows for any use. A tag of 4 or 8
   bytes is refused, whatever the backend takes.
8. **An IV is made by the backend, at random, when a request that encrypts
   gives none**, of the size the mode asks for, and is answered. The
   specification lets a client omit it when *Random IV* is true. Here it
   may omit it when *Random IV* is not said, too; with *Random IV* false
   the answer is *Missing Initialization Vector*. An IV that came in the
   request is not in the answer.
9. **Nothing stops a client from using a nonce twice, and the server does
   not know when one does.** It does not keep the IVs it sees: "The server
   does not store or otherwise manage the IV/Counter/Nonce" (section
   6.1.17). With GCM, ChaCha20 and ChaCha20-Poly1305 two messages under one
   key and one nonce give away the exclusive-or of the two, and with a tag
   also the means to forge one. When the server makes the nonce it is 96
   random bits. NIST allows 2^32 of those under one key (SP 800-38D,
   section 8.3): a key that encrypts more must be replaced before. *Usage
   Limits* of 2^32 objects on the key make the server hold it to that. The
   advice for a client is in [`crypt.md`](../crypt.md): give no nonce.
10. **With a tag, nothing of the clear data is given until the tag has
    verified.** The software plugin gives the pieces of long data as they
    come, as the contract lets it. The core keeps them, each in a buffer
    that is erased when it is dropped, answers each request with no
    *Data*, and gives the whole with the last. A mode the core does not
    know is treated as one with a tag.
11. **A decryption that fails has one answer**, *Cryptographic Failure*
    with one text, whether it was the tag, the padding or the length. That
    does not take away the oracle of CBC with padding: the client learns
    whether it decrypted, which is what the operation is for. Whoever may
    ask *Decrypt* gets the clear data anyway. What must not happen is that
    an application passes on to a stranger whether it failed; a mode with
    a tag has no such trap.
    The time says no more than the answer does: OpenSSL looks at the
    padding once all the data is decrypted, and each answer, good or bad,
    waits for its line of the audit trail.
12. **Data in several requests.** A request with *Init Indicator* begins
    and is answered a *Correlation Value* of 16 random bytes; the next
    bring it; the one with *Final Indicator* ends.
    - The value is of the client, the key and the operation that began. A
      value that was never given, of another client, another key or the
      other operation, ended, expired or in use by another request at this
      moment is *Invalid Correlation Value*, with one text for all.
    - A request that fails after its value was accepted ends the data, also
      when what fails is its audit line: the backend has had the piece, and
      the client that sends it again would have it encrypted twice.
    - The parameters may be repeated, the same. The IV, the additional
      data and the tag come with the first request (the specification:
      "this data MUST be supplied on the initial Decrypt request") and are
      *Invalid Field* in another.
    - A *Final Indicator* with neither a value nor an *Init Indicator* is
      *Invalid Field*: taken for whole data, it would encrypt the end of
      something as if it were all.
    - It has a size (`streams.max_bytes`), a time between two requests
      (`streams.idle_timeout_seconds`) and a number for each client
      (`streams.max_per_client`). What waited too long is forgotten the
      next time the table is looked at, by any request or by the task of
      the server, which looks every `journal.interval_seconds`.
    - It is in the memory of the process: a restart forgets it, and
      another node of the server does not know it.
13. **The audit trail has one line for each use, and the lines that wait
    are written together.** While one thread writes, the lines of the
    others wait; the next takes them all in one transaction. Nobody is
    answered before its line is saved, and if the group is not saved
    every request in it is refused and its data erased. A line the
    catalogue cannot hold (an identifier with a zero byte) fails alone.
    An *Encrypt* that takes *Usage Limits* has two lines: it changes the
    object, and the first is in the transaction that does.
14. **Nothing of the data, an IV, additional data or a tag is written
    anywhere.** The core never formats a value that holds them: the types
    of the contract for this call show an IV and a tag in their `Debug`.
    When the backend refuses, the log has the kind of its error and not
    its text, unlike in every other call: a plugin could quote what it was
    given.

## Consequences

- The mandatory cases CS-BC-M pass, in continuous integration, but
  **CS-BC-M-13-20**. It registers a key with *Random IV* true, encrypts,
  and has as the answer the IV and the data of one run. A server passes it
  to the letter only if its random IV is `FF0203...16` every time. The
  profiles let the output vary where "the operation inherently contains
  variable output" (KMIP Profiles 2.0, section 4.1.1), and the cases of
  2.1 and 3.0 have a symbol there. The player lets it vary only with a key
  the server made. It is the player that must change, in KMIPKit. The same
  case with the two symbols passes.
- **KMIP 3.0 deactivates a key when its *Usage Limits* are reached**
  (section 4.67), and this server does not: the case CS-BC-M-7-30 expects
  *Permission Denied* of the next *Encrypt*, which is what it gets, and
  the *State* stays *Active*, in which the key still decrypts.
- The clear data of long data with a tag is in memory until its end: at
  most `max_bytes` for each, `max_per_client` for each client. An operator
  who enrols many clients lowers one of them.
- The backend is not told that the core forgot long data: the contract has
  no call for it, and the plugin forgets it by itself. A `max_streams` of
  the plugin that is reached is *Server Limit Exceeded*.
- *Data* that names the output of another item of the batch is *Feature
  Not Supported*. So is a public or a private key: RSA comes with the
  asymmetric cases.
- An *Encrypt* and a *Decrypt* are never undone (*Undo*): what they
  answered is in the hands of the client.
- The group of lines puts one commit between a request and its answer, no
  matter how many wait. What it costs is in
  [`performance.md`](../performance.md).

## Alternatives

- **To keep the ciphertext of long data with a tag, and decrypt it whole at
  the end.** Nothing clear would wait in memory. But the whole has to fit
  in one call to the backend, and what was encrypted in pieces could then
  not always be decrypted.
- **To audit after the answer.** Faster, and a use that nobody can account
  for if the server stops in between.
- **To let a *Deactivated* key decrypt.** Many servers do. It would be the
  permission the specification calls special, given to everyone.
