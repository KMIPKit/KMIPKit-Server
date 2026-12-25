# 0041. The report of the checker

**Status:** Accepted · 2026-12-25

## Context

The design calls it the "plugin verified" report (section 3.11): its first
line says what was tried, and that the core has had no external audit. The
report there was had a line with the plugin and the contract, the checks,
and three totals. A check that was skipped did not say whether the plugin
does not do the thing, or the checker does not know how to try it. People
who do not know the project will read these reports, and machines will.

## Decision

1. **The first line says what was tried and what was not**: the checker and
   its version, the plugin, its version and its author, the contract, the
   day in UTC, that no KMIP was spoken, each library the plugin said it
   loaded with its SHA-256 and whether the file has it, and that the core
   has had no external audit. The second line says that it is what was seen
   that day with that backend, and that nothing in it is signed.
2. **A check ends in one of four ways**: passed, failed, not declared, not
   tried. "Not declared" is the plugin's: the server will not ask for it.
   "Not tried" is the checker's: it does not know the cipher, or was not
   asked to. `Outcome::Skipped` is "not declared", and `Outcome::NotTried` is
   new.
3. **The same report as JSON**, `Report::to_json`: one object, with a
   `format` number. `kmipkit-server check-plugin <file> --json <file>` writes
   it.
4. **The word "verified" is not in the report**, nor "certified", "secure",
   "safe", "compliant", "approved" nor "guarantee". A test holds it to that.
   [`plugin-report.md`](../plugin-report.md) says what a report with no
   failure means, and what it does not.
5. **The report is not signed.**
6. **The report does not repeat what a plugin must not show.** A check that
   fails quotes the error of the backend. Before that text goes in the
   report, everything check 14 looks for is replaced with `<hidden>`: the
   material of a key, the data of a call, a secret of the settings, in
   every way they are looked for. Check 14 says that it was shown.
7. **`serde_json` writes the JSON.** The checker depends on it now. It was
   in every build already: `kmipkit` brings it, and the example plugin uses
   it.

## Reasons

- **Why "no KMIP was spoken" and not the versions of KMIP.** The design asks
  for "KMIP such". The checker calls the contract, which knows no version of
  KMIP, and a line that named 2.0, 2.1 and 3.0 would be read as "it was
  tried in them".
- **Why no signature.** A signature says who made the report, and the
  project has nobody to say that a key is of a vendor. A report that looked
  signed would promise more than it is.
- **Why what is hidden is taken out.** Reports are pasted in issues and
  sent by mail. A plugin that puts a PIN in an error has a defect, and its
  author learns of it from the report: the report must not be the second
  place where the PIN is written.
- **Why the date is of the day.** The hour adds nothing, and the clock of
  the machine is not evidence.

## Alternatives rejected

- **A badge, or a line "PLUGIN VERIFIED"** at the end. It would be copied
  without the rest.
- **To write the JSON by hand.** Forty lines to escape a text well, where
  the library is already compiled.

## Consequences

- The last line of the report changed: `9 passed, 0 failed, 5 not declared,
  0 not tried`. What read the old one reads the JSON now.
- `Report` has three fields more, and `Outcome` a variant more: code that
  matched on it is compiled again.
