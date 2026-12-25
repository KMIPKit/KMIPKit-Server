# 0040. Every promise has a check, or a reason

**Status:** Accepted · 2026-12-25

## Context

The checker was born with the contract and grew with each plugin: eleven
checks, then thirteen. Each was written when a backend needed it. Nobody had
gone through [`contract.md`](../contract.md) from the first line to the last
to see which of its promises a check looks at, and several had none: a tag
that travels apart, an IV the backend chooses, a destroyed key that every
call forgets, a late `destroy_key`, the hash of a library. Some checks had
never been seen to fail. People who do not know the project will write
plugins and take "it passes the checker" as their evidence.

## Decision

1. **The page [`contract-checks.md`](../contract-checks.md) is the base.** It
   has every promise of `contract.md`, in its order, with the check that
   looks at it, or the reason why nothing can. A change of `contract.md`
   changes that page.
2. **A check counts when a broken backend makes it fail.** The fake backend
   can be told to break one promise (`Fault`), and a test runs the checker
   with each: the check that looks at that promise fails, says why, and no
   other check does. A row of the page with a check and no broken backend
   says "none", and the page counts them at its end.
3. **The page is held to the code.** A test fails when a fault is not in the
   page, or is in a row that does not name the check that catches it.
4. **The thirteen checks keep their numbers.** A promise that belongs to one
   of them is looked at there. What is new and belongs to none is check 14.
5. **Check 14: nothing secret is shown.** Every error and every answer of
   the other checks is read as it comes, written with `Display` and with
   `Debug`, for the material of the keys that were imported or exported, the
   data, the tag and the MAC of each call, and a secret that the checker
   puts in the settings it gives `open`. They are looked for as they are, in
   hexadecimal, in base64 and as a list of numbers. The author names the
   secrets of the real settings (`Options::secrets`), because the checker
   cannot tell a PIN from a path.
6. **`check_with` takes what the author has to tell** (`Options`). `check`
   is `check_with` with nothing told.

## Reasons

- **Why the fake and not a second backend that is wrong.** One backend that
  is right in everything but one thing shows that a check catches that
  thing, and nothing else. A backend written to be wrong fails many checks
  at once and proves none.
- **Why the secrets are looked for in the answers and not in a log.** The
  log of a plugin is its own: a file, the journal of systemd, nothing. What
  every plugin gives the server is the detail of its errors, which the
  server writes in its own log.
- **Why bytes of fewer than 8 are not looked for.** They are found by
  chance. A secret the author names is looked for from 4 bytes, and the
  documentation says that one of four digits may be found in a number that
  is not it.

## Alternatives rejected

- **A new number for each promise.** Forty checks, most of one line, and
  every page and test that says "check 6" wrong.
- **To fail a row with no broken backend.** The four that are left have no
  broken backend because the fake cannot be wrong in that way without
  becoming another backend: it has no CBC, and it destroys at once.

## Consequences

- A plugin that passed thirteen checks may fail now. The software plugin
  passes, and the PKCS#11 plugin and the spike bridge are tried in
  continuous integration.
- The contract did not change (decision 0032). What the checker found that
  the contract does not say is in
  [`contract-notes.md`](../contract-notes.md#the-checker-whole-against-contract-02).
