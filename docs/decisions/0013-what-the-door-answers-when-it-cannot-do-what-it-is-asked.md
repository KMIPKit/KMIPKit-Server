# 0013. What the door answers when it cannot do what it is asked

**Status:** Accepted · 2026-12-22

## Context

The door is the part of the core that a stranger on the network reaches:
the listener, the reader of requests, the clients and their permissions.
KMIP says what a valid request is answered. It says less about a request
the server cannot read, will not perform or cannot answer whole, and the
three versions do not always agree. Each case below is one where the
specification leaves a choice, and what was chosen.

The section numbers are those of KMIP 2.1 unless another version is
named.

## Decision

1. **A request in a version the server does not speak gets a KMIP error,
   and the connection stays open.** The reason is *Unsupported Protocol
   Version* (section 11.46: "the operation cannot be performed with the
   provided protocol version"). The response must be in some version, and
   it cannot be the client's: it is in the newest the server speaks that
   is not newer than the request's, and in 2.0 when there is none, as for
   KMIP 1.x ([decision 0001](0001-scope-kmip-2-0-2-1-and-3-0-no-1-x.md)).
   A client of 1.x reads the status and the reason of a 2.0 response: the
   header and the batch item have the same shape.
2. **What is not a request gets *Invalid Message***, in the version of its
   header if that can be read and in 2.0 if not. When the bytes are a
   whole TTLV item, the connection stays open: the next message starts
   where this one ends. When they are not (noise where a message starts, a
   length over the limit), the server answers once and closes, because it
   cannot know where the next message starts.
3. **A request over a limit of the server gets *Server Limit Exceeded***:
   too large, too deep, or with too many items. None of its items is
   performed.
4. **A refusal of the whole request is one batch item without
   *Operation***: section 8.6 asks for it only "if specified in Request
   Batch Item", and no item was read.
   When the request was read and its header asks for what the server does
   not do, every item fails with the same reason and keeps its operation
   and its *Unique Batch Item ID*, so that a client matches each answer.
5. **What is not supported is refused, and never ignored:**

   | In the request | Reason |
   |---|---|
   | *Batch Error Continuation Option* *Undo* | *Feature Not Supported*. KMIP 3.0, section 11.5: "if a server does not support the Undo capability and a client sends this option in a request, the request should be rejected as not supported". *Query* says *Batch Undo Capability* false |
   | *Asynchronous Indicator* *Mandatory* | *Feature Not Supported*. *Prohibited* and *Optional* are answered at once |
   | *Authentication* in the header | *Authentication Not Successful*. A client is its certificate ([decision 0014](0014-a-client-is-an-enrolled-certificate.md)); a password nobody checks must not look accepted |
   | A critical *Message Extension*, in any item | *Unknown Message Extension*, for every item. Section 9.13: the receiver that does not understand it "SHALL reject the entire message", and this server understands none |
   | *Batch Count*, *Batch Order Option* or *Unique Batch Item ID* in KMIP 3.0 | *Invalid Message*: KMIP 3.0 has none of them (sections 8.1.2 and 8.1.3) |
   | A *Batch Count* that is not the number of items, in KMIP 2.x | *Invalid Message* |
   | An operation the server does not perform | *Operation Not Supported* |

6. **Permission comes before everything about the operation.** A client
   that asks for an operation that is not written for it is answered
   *Permission Denied* whether the server performs it or not. The answer
   then says nothing about the server.
7. **A batch is performed in the order of the request, always.** *Batch
   Order Option* false lets the server choose an order (section 9.8), and
   this is one; KMIP 3.0 has no other. After a failure the batch stops
   (section 9.6: "if not specified, then Stop is assumed") and the items
   that follow have no response;
   with *Continue* it goes on. The *ID Placeholder* (section 6.1) starts
   empty in each request and is gone at its end.
8. **Maximum Response Size** (section 9.12). The item that would make the
   response larger than the client asked fails with *Response Too Large*
   and keeps its operation, as the OASIS test cases MSGENC expect; the
   batch then stops or goes on as for any failure. If that failure does
   not fit, it goes without its *Result Message*, which KMIP does not
   require; if not even so, it is sent, being the least there is to say,
   and the batch ends. An operation that changes something will have to know
   before it does it; the four operations of today change nothing.
9. **Every response has *Time Stamp* and *Server Correlation Value*.** The
   value is `<run>-<number>`: 64 random bits taken when the server starts,
   in hexadecimal, and the number of the request. The log has it on every
   line about the request. (Decision 0017 changed this for a request that
   has a *Client Correlation Value*: its response has none of the
   server's.)
10. **Query tells what the server does today.** The operations are the
    four of the door and what the rest of the core lists, and no operation
    is performed that is not listed. The other functions answer nothing
    until there is something to say: *Query Objects* answers the six types
    of object a client can register. *Interop* is there because the
    server is a laboratory (section 6.1.26: it "SHALL NOT be available in
    a production server"), and it only writes to the log.

## Consequences

- A client of KMIP 1.x learns in a KMIP response why it is not served. It
  must read a 2.0 response to learn it.
- A client that sends credentials is refused though its certificate is
  good. That is on purpose, and the reason says where to look.
- A request with *Undo* performs nothing, not even what would succeed.
  (No longer: [decision 0024](0024-the-undo-of-a-batch.md) undoes what
  is of the catalogue alone.)
- A client cannot tell an operation the server lacks from one it was not
  given, unless it was given it.
