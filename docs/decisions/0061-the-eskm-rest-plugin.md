# 0061. The ESKM plugin, over REST

**Status:** Accepted · 2026-12-26

## Context

The plugins there are keep the keys in a file, in a token and in another
server of KMIP. None shows the contract over an interface of a vendor that is
something else, which is what most who write one will have. The ESKM of Utimaco
has such an interface, REST, besides KMIP.

It is a demonstration. For an ESKM the
[KMIP bridge](0036-the-kmip-bridge.md) does more, and nothing here is meant to
take its place. There was no ESKM to try it with: it follows the *RESTful API
Reference* of Utimaco (document 2021-0056, version 8.50.0).

## Decision

1. **A process of its own**, `kmipkit-plugin-eskm`. The server has no code of
   it, and does not change.
2. **HTTP is written here**: one request for each connection, over the TLS of
   OpenSSL, which the workspace has. What it reads is a status, a length or
   chunks, and a body of 64 KiB at most. The reasons:
   - The client of `hyper` needs a crate that is not in the workspace, and an
     asynchronous runtime under a contract that is synchronous.
   - Its buffers cannot be erased, and the password and the bytes of a key go
     through them. Here each buffer is erased.
   - It must be known whether a request was sent. A connection that is kept
     and that the other side closed leaves that in doubt, so none is kept. The
     price is a handshake for each request.
3. **No encryption.** The interface takes no IV: two messages that begin the
   same would show it. What cannot be done well is not declared.
4. **A pair whose private key must not leave is refused**, if the ESKM does not
   give its public key. The plugin destroys what it made, and says why. It does
   not make the key exportable to get it: the client asked for the contrary.
5. **What the reference does not say is not guessed.** RSA keys are not
   imported nor given, and what is signed is held to the smaller of the two
   limits it may mean. A digest is not signed.
6. **What it makes, it looks at**: the algorithm, the length and whether it may
   leave. Another key than the one asked for is deleted. A signature is
   verified with the public key before it is given.
7. **The public key is in the reference** of a pair, in the catalogue, so a
   signature takes one request. The name is in it too, and a reference is held
   to the object it was made for.
8. **The certificate is always verified**, against an authority the settings
   name and no other. The password is in a file only the user of the plugin can
   read.
9. **The words of an error of the ESKM are not repeated**: they may have in
   them what it was sent.

## Consequences

- No new dependency.
- The checker passes over a fake ESKM, written from the same document as the
  plugin. What both understood wrong, no test finds:
  [`plugin-eskm.md`](../plugin-eskm.md) lists what only a real one can answer.
- The checker makes its pair with a private key that must not leave, so with an
  ESKM that follows its reference it signs nothing. The tests of the plugin do.
- How a file with a secret is read is written twice, here and in the PKCS#11
  plugin. A third plugin that needs it is the time to put it in
  `kmipkit-plugin-common`.
- The name of the ESKM is looked up by the system, whose time is not under the
  deadline of the call.
