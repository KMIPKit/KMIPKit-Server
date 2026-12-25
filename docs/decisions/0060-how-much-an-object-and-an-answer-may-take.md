# 0060. How much an object and an answer may take

**Status:** Accepted · 2026-12-25

## Context

The door limits what a client sends: 1 MiB in a request, 64 items in a batch
([`configuration.md`](../configuration.md), `limits`). Nothing limited what
that leaves behind or brings back:

- One request had room for 65000 *Name*s. The server compares the attributes
  of a request with one another, which is two thousand million comparisons,
  or a *Locate* that joins as many tables. A *Locate* with 500
  attributes failed after 13 seconds, and the PostgreSQL of the tests, with 512
  MB, did not answer the next ones either.
- *Add Attribute*, a hundred times with 1 MiB, left an object with 100 MiB. A
  batch of 64 *Get Attributes* of it, a request of 4 KiB, asked the server for
  more than 6 GiB.

A client is enrolled and has its permissions, but one with a fault takes the
server from all the others.

## Decision

1. **An object has 1000 attributes at most, and 1 MiB of them.** Two settings,
   `objects.max_attributes` and `objects.max_attribute_bytes`. What a client
   gives to a new object is counted before it is looked at one by one, and
   everything the object has when a client gives it one more, or a larger one.
   The answer is *Server Limit Exceeded*.
2. **An object that is over the limit already may be made smaller**, and
   changed in what does not make it larger: an operator who lowers the setting
   locks nobody out.
3. **A response has 16 MiB at most**, `limits.max_response_bytes`, or the
   *Maximum Response Size* of the request if it is less. What does not fit is
   *Response Too Large*, as with the client's own limit
   ([decision 0013](0013-what-the-door-answers-when-it-cannot-do-what-it-is-asked.md),
   point 8): an operation that changes something asks before it does, and the
   batch goes on or stops as after any failure.
4. **A *Locate* names 64 attributes at most**, `locate.maximum_attributes`, and
   200 is the most the setting takes. PostgreSQL was seen to need 0.1 seconds
   with 64 of them and 1.4 with 200.
5. **Each item of a response is measured once**, and the sum is kept. The
   response was written whole again for each item.

## Consequences

- A client of a large batch of *Get* that asks for no *Maximum Response Size*
  may be answered *Response Too Large* in the last items. It asks for those
  again, in another request.
- A response is measured before it is sent also when the client gives no size:
  its bytes are written three times and not once. They are erased each time.
- The attributes the server gives, some twenty, are not counted when an object
  is made. They are when it changes.
