# 0014. A client is an enrolled certificate

**Status:** Accepted · 2026-12-22

## Context

The server knows its clients by the certificate each shows in the TLS
handshake. The design left open how a certificate is tied to a client,
and three things with it: how a name is compared, what an expired
certificate gets, and what a certificate of the right authority gets when
nobody enrolled it.

A name in a certificate is written by its issuer. Two different names can
print as the same text: other encodings of one letter, letters that look
alike, the order of the parts, a comma inside a part. A rule that
compares names as text can be passed by an issuer that chooses its text.

## Decision

1. **A client is enrolled in the configuration file, in one of two ways.**
   - *By fingerprint*: the SHA-256 of the whole certificate, in DER. That
     certificate and no other.
   - *By issuer and subject*: the operator gives a certificate of the
     client. The server takes its subject, as the bytes of its DER
     encoding, and the public key of the authority that signed it, which
     must be one the listener accepts. A certificate is of this client if
     its subject has exactly those bytes and that key signed it. A
     certificate that renews the first one is the same client.
2. **Nothing is compared as text.** Not the subject, and not the issuer:
   the issuer is the key that signed, whatever it is called. Two
   authorities with one name are two authorities.
3. **A certificate with no subject cannot be enrolled by issuer and
   subject**: every such certificate of that authority would be the
   client. The names in *Subject Alternative Name* are not looked at.
4. **A fingerprint wins.** A certificate that fits a fingerprint and an
   issuer and subject is the client of the fingerprint.
5. **An expired certificate gets nothing**, and neither does one that is
   not valid yet: TLS refuses both in the handshake, enrolled or not.
   The time is that of the server.
6. **A certificate of the right authority that is not enrolled gets
   nothing.** The handshake ends, because TLS checks the authority and
   the server needs the certificate to look it up. Then the connection is
   closed: no byte is read from it and none of KMIP is written. The log
   has the fingerprint, to enrol it if it should be a client.
7. **What is not written is denied.** Each client has the list of
   operations it may ask for. A client sees the objects it owns. An
   object it may not see answers as one that does not exist: the same
   reason, the same words, through one function (`door::seen`) that an
   operation calls after it looked the object up, so that both cost the
   same lookup.

## Consequences

- To take a client out, the operator removes it from the file and starts
  the server again. There is no list of revoked certificates yet.
- Enrolment by issuer and subject trusts the authority not to sign that
  subject for someone else. Enrolment by fingerprint trusts nobody, and
  must be done again when the certificate is renewed.
- An authority that changes its key, keeping its name, is another issuer:
  its clients are enrolled again.
- A client with a good certificate that nobody enrolled sees a closed
  connection and no reason. The reason is in the log of the server.
- Sharing objects between clients needs more than this: it arrives with
  the operations that have objects.
