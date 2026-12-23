# Encrypting and decrypting

What the server does when a client asks *Encrypt* or *Decrypt*. The
reasons are in [decision 0026](decisions/0026-encrypt-and-decrypt.md).

The backend encrypts, with the key it keeps. The key does not leave it.
What each plugin has is in its own page: the ciphers of the software
plugin are in [`plugin-software.md`](plugin-software.md), "What it does".

## Before you use it

- **Prefer AES-GCM or ChaCha20-Poly1305.** They say when the data was
  changed. CBC, ECB and ChaCha20 do not.
- **Give no IV when you encrypt.** The server makes one at random and
  answers it. Keep it beside the data: *Decrypt* needs it. **A nonce you
  give twice with one key breaks GCM, ChaCha20 and ChaCha20-Poly1305**, and
  the server cannot tell you that you did: it keeps no IV.
- **A key makes at most 2^32 messages with a random nonce** in GCM or
  ChaCha20-Poly1305. *Usage Limits* of 4294967296 *Object*s on the key make
  the server hold it to that.
- **CBC with padding tells who may decrypt whether the padding was right**,
  because the answer is an error or not. Never let a stranger see which.
- ECB is here because the KMIP profiles ask for it. Do not choose it.

## Which key

A symmetric key of the client that asks, *Active*, with *Encrypt* or
*Decrypt* in its *Cryptographic Usage Mask*.

| What is wrong | KMIP 2.0 | KMIP 2.1 and 3.0 |
|---|---|---|
| There is no such object, or it is not the client's | *Object Not Found* | the same |
| It is a public or a private key | *Feature Not Supported* | the same |
| It is another kind of object | *Invalid Object Type* | the same |
| It is not *Active* | *Permission Denied* | *Wrong Key Lifecycle State* |
| *Encrypt* from its *Protect Stop Date* on | *Permission Denied* | *Wrong Key Lifecycle State* |
| *Decrypt* before its *Process Start Date* | *Permission Denied* | *Wrong Key Lifecycle State* |
| The mask does not allow it | *Incompatible Cryptographic Usage Mask* | the same |
| Its *Usage Limits* do not allow that much (*Encrypt* only) | *Permission Denied* | the same |
| The backend does not have it | *Key Value Not Present* | the same |

In KMIP 3.0 a *Protect Stop Date* that has come deactivates the key, so it
does not decrypt either. In 2.x it still does.

## With which parameters

The *Cryptographic Parameters* of the request, or else the first of the
key. They are not mixed.

| What is wrong | The answer, in every version |
|---|---|
| A cipher, a mode or a padding the backend lacks | *Unsupported Cryptographic Parameters* |
| Parameters that cannot be: no mode for a block cipher, an IV of another size, a tag in a mode that has none | *Bad Cryptographic Parameters* |
| A *Tag Length* that is not 12 to 16 | *General Failure* |
| *Decrypt* with no IV, or no tag, in a mode that needs it | *Invalid Message* |
| *Encrypt* with no IV and *Random IV* false | *Missing Initialization Vector* |
| No *Data*, when it comes in one request | *Invalid Message* |
| *Data* that is the output of another item | *Feature Not Supported* |
| The data does not decrypt: its tag, its padding or its length | *Cryptographic Failure*, always with the same text |
| More data than the backend takes at once | *Server Limit Exceeded* |

## Data in several requests

1. The first has *Init Indicator* true, and the parameters, the IV, the
   additional data and, to decrypt, the tag. The answer has a *Correlation
   Value*.
2. The next have the *Correlation Value* and more data.
3. The last has *Final Indicator* true too, and may have no data. To
   encrypt, its answer has the tag.

An answer has the *Data* that is ready, which may be none. **To decrypt
with a tag, no answer has any until the last**, which has it all if the
tag verifies. If it does not, the client gets *Cryptographic Failure* and
nothing of the data.

| What is wrong | The answer |
|---|---|
| The *Correlation Value* is not one of this client, this key and this operation, or it ended, or it waited too long | *Invalid Correlation Value*, which does not say which |
| Other parameters than the first, or an IV, additional data or a tag again | *Invalid Field* |
| More data than `streams.max_bytes`, or more at a time than `streams.max_per_client` | *Server Limit Exceeded* |

A request that fails ends the data, unless it is refused for its key or
its *Correlation Value*. A restart of the server ends all of it. The
limits are settings ([`configuration.md`](configuration.md), `streams`).

## What is left of it

Nothing of the data, the IV or the tag, in the catalogue or in the log.
The audit trail has one line for each request: who, which operation, which
key, and how it went. An *Encrypt* that takes *Usage Limits* has two. If
the line cannot be written, the client gets *General Failure* and no data.

The buffers of the data are erased from memory when the answer has been
sent, and those of data that nobody ended when it is forgotten. The
buffers of TLS are OpenSSL's.

## What it does not do yet

- No public or private key: no RSA.
- No use of a *Deactivated* or *Compromised* key, not even to decrypt.
- In KMIP 3.0, a key whose *Usage Limits* are reached is still *Active*.
- *Get Usage Allocation* is not performed.
- Data in several requests is known to the process that began it alone.
