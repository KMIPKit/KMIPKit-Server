# 0021. Locate: a search in the catalogue

**Status:** Accepted · 2026-12-23

## Context

*Locate* (KMIP 2.0, section 6.1.27; 2.1, section 6.1.28; 3.0, section
6.1.34) searches the objects by their attributes: "Returned objects SHALL
match all of the attributes in the request", "in descending order of
object creation (most recently created object first)", with *Maximum
Items* and *Offset Items* for pages and, if the server wants, *Located
Items*: "the count of all objects that satisfy the identification
criteria". The Baseline Server of the three versions has it (KMIP
Profiles, section 5.1.2).

The catalogue had a search since its first day, `find_objects`, with no
owner, no page and no limit, and nothing called it. Four things were
open:

- **Who sees what.** A client sees the objects it owns
  ([decision 0014](0014-a-client-is-an-enrolled-certificate.md)), and an
  object it may not see answers as one that is not there. A search that
  counted the objects of the others, or took longer because of them in a
  way a client can tell, would say what the rest of the server hides.
- **The size.** A catalogue may have a million objects. A search that
  reads them all, or answers them all, is a way to stop the server.
- **The state.** "The state is counted, not waited for"
  ([decision 0018](0018-attributes-in-one-form-and-a-state-that-is-counted.md)):
  the catalogue keeps the state the last operation left, and a date that
  has come since moves it when it is read. A search by *State* has to
  find what *Get Attributes* would say, and no operation wrote that.
- **What a client sends.** The name of a vendor attribute and every value
  of a search are texts of the client, and they reach the database.

## Decision

### What is searched

1. **The catalogue is asked for the objects of the owners the client
   sees, and for nothing else.** `Permissions::owners_seen` says who they
   are, the same answer as `sees`, and it is a condition of the statement
   itself, in the page and in the count. Nothing of the object of another
   is read, so nothing of it can be told: not that it is there, not how
   many there are.
2. **Every attribute this server keeps can be searched**, those the
   server sets too. An attribute is compared as it is kept
   (decision 0018): a text and a number whole and exactly; a *Name* by
   its text; a structure by its whole value. A vendor attribute is found
   by its *Vendor Identification*, its *Attribute Name* and its value.
3. **The rules of section 6.1.28, each as it says.** A date alone is that
   moment, two of the same attribute are a range with its limits, and the
   largest date is no date. A *Cryptographic Usage Mask* asks for its
   bits, and the object may have more. *Storage Status Mask*: without it
   only on-line objects, and a destroyed object only when the mask says
   so; this server archives nothing. *Object Group Member* *Fresh* asks
   for the members of the group whose *Fresh* is true. In KMIP 3.0,
   *Object Class Mask*: every object of this server is a User object.
4. **The *ID Placeholder*** is the object found if it is one, and is
   emptied otherwise, also when nothing is found: what follows in the
   batch "SHALL proceed only if a single object is returned by Locate".
5. **A search this server cannot do right is refused, not answered
   short.** An attribute it keeps of no object is *Invalid Attribute*: to
   answer that nothing has it would say what the server does not know.
   A search by *Usage Limits* (a comparison of two numbers inside one
   value) and *Object Group Member* *Default* (this server has no policy
   that makes one member the default) are *Feature Not Supported*.
6. **A *Locate* writes one line in the audit trail**, with no object.

### The state

7. **A search by *State* asks for the state of now**, as
   `attributes::state_at` counts it, in the version of the request: in
   KMIP 3.0 a *Protect Stop Date* that has come deactivates, and in 2.x it
   does not. The store has it as one condition, `StateAt`, and the
   battery of the store holds the two together: every stored state with
   every date before and after, in both ways of counting, must find the
   objects `state_at` says.
8. **The three dates are beside the state in the table of objects**
   (`activation_date`, `deactivation_date`, `protect_stop_date`), written
   by the store whenever it writes the object, from its attributes of
   those names. The first form of the search read them from the table of
   attributes, inside the condition, and PostgreSQL planned it badly:
   with twenty thousand objects it took 150 ms, and it grew faster than
   the catalogue. With the dates in the row the state of now is an
   expression over one row.
9. **So is the *Cryptographic Usage Mask*** (`usage_mask`), which a
   search does not compare whole: it asks for some of its bits.
   PostgreSQL has no count of how many rows have a bit, takes it for few,
   and with a mask and an algorithm together, which is what a client asks
   for, it read every object of the catalogue: 17 seconds with a million.
   In the row of the object the mask is a filter of the objects the
   search is walking already. These four names are all the store knows
   of the attributes it keeps.

### The size

10. **Every search has a limit.** The store takes no search without one.
   A *Locate* answers at most `locate.maximum_items` identifiers (1000
   unless told), which is also what it answers when the request names no
   *Maximum Items*: "the server ... MAY impose an internal maximum limit
   due to resource limitations". A client that wants the rest asks for
   the next page with *Offset Items*.
11. **The order is whole**: by the number the catalogue gives an object
    when it is created, the most recent first. Two pages of one search
    share no object. An object created or removed between two pages moves
    the ones after it by one: a page is of a moment, and the specification
    has no cursor.
12. ***Located Items* is counted up to a number**,
    `locate.count_up_to` (10000 unless told). A search that finds more
    does not say how many: "a server MAY elect to omit this value from
    the Response if it is unable or unwilling to determine the total
    count". A page that is not full is the last one, and its count is not
    asked of the catalogue at all. Counting is what a search of a value
    most objects have costs most, so the number is not large.
13. **One index more**: `objects_by_owner (tenant, owner, seq)`, which a
    search of one owner walks backwards and leaves at its limit. A search
    by a value few objects have, a *Name* or a vendor attribute, starts
    from the indexes of texts and numbers the catalogue had.
14. **PostgreSQL is told that a value belongs to its attribute**
    (`CREATE STATISTICS` on the name of an attribute with its number, and
    with its text). Which of the two ways above is the fast one depends
    on how many objects have the value, and PostgreSQL counted the values
    of all the attributes together: 256 is the length of half the keys
    and the date of none.

### What a client sends

15. **No text of a client is part of a statement.** The search is put
    together from the constants of `sql.rs` and the numbers of its
    parameters, and every value is a parameter: the tenant, the owners,
    the name of the attribute and what it is compared with. The battery
    searches by texts that look like statements, and so does
    `tests/locate.rs`, through the door.

## Measured

With a million objects and seven million rows of attributes, 2.5 GB, in
the PostgreSQL 18 of the tests: a container with 512 MB of memory and
128 MB of shared buffers, so that most of the catalogue is read from the
disk the first time. Three of four objects belong to the client that
asks. Each search answers 1000 identifiers at most, and is counted up to
10001. `cargo test -p kmipkit-server-postgres --test big -- --ignored
--nocapture` repeats it.

| A search | Found | The first time | Again | Counted |
|---|---|---|---|---|
| By a name one object has | 1 | 89 ms | 3 ms | 5 ms |
| By a name nobody has | 0 | 2 ms | 1 ms | 1 ms |
| By the name of an object of another | 0 | 4 ms | 2 ms | 1 ms |
| By a vendor attribute a thousand have | 1000 | 260 ms | 11 ms | 9 ms |
| With no attribute, the first page | 1000 | 6 ms | 2 ms | 5 ms |
| With no attribute, after a hundred thousand | 1000 | 116 ms | 22 ms | 6 ms |
| On-line objects alone, the first page | 1000 | 5 ms | 3 ms | 5 ms |
| By the state Active, which most are in | 1000 | 110 ms | 9 ms | 11 ms |
| By the state Pre-Active, which a date ends | 1000 | 16 ms | 8 ms | 44 ms |
| By the state Compromised, which four are in | 4 | 49 ms | 48 ms | 45 ms |
| By a type ten objects are of | 10 | 49 ms | 50 ms | 47 ms |
| By a range of dates with a hundred objects | 75 | 6 ms | 2 ms | 2 ms |
| By a mask one object in fifty has | 1000 | 29 ms | 22 ms | 51 ms |
| By a mask nobody has | 0 | 752 ms | 111 ms | 56 ms |
| By the algorithm nearly all have | 1000 | 34 ms | 7 ms | 117 ms |
| By the algorithm one in a thousand has | 1000 | 238 ms | 9 ms | 7 ms |
| By that algorithm and the mask most have | 1000 | 26 ms | 14 ms | 124 ms |
| By that algorithm, in a group of a thousand | 1000 | 1.3 s | 23 ms | 30 ms |
| By a name and a type together | 1 | 2 ms | 1 ms | 1 ms |

The slow ones the first time are the disk: a thousand objects found by
an attribute are a thousand pages, each read once.

## Consequences

- A second schema change, `0002_search.sql`: the four columns, filled
  from the attributes of the objects there are, the index and the
  statistics.
- `Transaction::find_objects` takes a `Search` and `count_objects` is
  new. `Permissions` has `owners_seen`. Another store, and another way
  of giving permissions, have these to write.
- A client needs `Locate` among its `operations`.
- Two settings, in a block of their own, `locate`
  ([`configuration.md`](../configuration.md)).

## What is left

- A search by a state, a type or a mask that few objects have reads
  every object of the owner to find them: the measure above says how
  long. An index by state is one line of a schema change, when a
  catalogue asks for it.
- *Offset Items* is counted from the start each time: a page far from
  the start costs what the pages before it cost.
- A client sees the objects of one owner, itself. With users and groups
  it will see those of several, and PostgreSQL then reads every object
  the search finds before it answers a page (`store.rs` says where).
- Parts of a structure: "all of the structure fields are not REQUIRED to
  be specified" (KMIP 2.x; 3.0 does not say it). The library does not
  read a *Link* without its type, so such a request is *Invalid Message*.
- A search by *Usage Limits*.
