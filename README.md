# KMIPKit-Server

A standard KMIP server, written in Rust, that a vendor adapts to its product
with a plugin. The server carries the protocol, the clients, the permissions,
the catalogue of objects, their states and the audit trail; the plugin keeps
the keys and does the cryptography.

> **Not for production.** Do not put production keys behind it. It is a
> laboratory server, with no external audit and one maintainer. Today it
> makes, keeps, gives and destroys keys, and encrypts and decrypts with the
> symmetric ones; it does not sign, and it is not packaged yet.

Read this first:

- **It speaks KMIP 2.0, 2.1 and 3.0, and never KMIP 1.x.** KMIP 3.0 is
  still an OASIS draft, and the server follows the drafts. A client that
  speaks only KMIP 1.x is answered an error: VMware vSphere, for one, asks
  for 1.1.
- **One server, one plugin.** A server serves one backend (an HSM, another
  key manager, an encrypted file). Two backends are two servers.
- **Code from outside cannot be merged yet.** Bug reports and ideas are
  welcome; pull requests are read and answered, and stay open
  ([Contributing](#contributing)).
- **It is AGPL-3.0, with a commercial licence for those who need one**
  ([Licences](#licences)).

## Licences

Each folder has one licence, and each package states it in its `Cargo.toml`.

| Folder | What is in it | Licence |
|---|---|---|
| `server/` | The core: the server as a library, its catalogue on PostgreSQL, the executable | AGPL-3.0-only |
| `plugins/` | The plugins of this project: software now; PKCS#11, a bridge to another KMIP server and ESKM later | AGPL-3.0-only |
| `contract/` | What the author of a plugin builds on: the contract (a Rust trait and its types), the checker a plugin must pass, a fake backend for tests; later the plugin's side of the gRPC adapter and an example plugin | Apache-2.0 |
| Everything else | The rules of the repository (`xtask/`), the documentation, the workflows | AGPL-3.0-only |

The texts are [`LICENSE`](LICENSE) (the GNU Affero General Public License,
version 3) and [`contract/LICENSE`](contract/LICENSE) (the Apache License,
version 2.0).

Two rules keep the two apart, and `cargo xtask check` fails a change that
breaks either: what is in `contract/` never depends on the core nor on the
plugins of this project, and the licence of each package is the one of its
folder. So a vendor writes a plugin on Apache-2.0 code only. A program that
compiles the core in is a work with the core, under the AGPL. The reasons are
in [decision 0002](docs/decisions/0002-licences-the-apache-boundary-and-outside-contributions.md).
None of this is legal advice.

**A commercial licence**, for those who cannot use the core under the AGPL,
is available from the maintainers: write to vgarciaaguilar97@gmail.com, or
see the organisation's page, <https://github.com/KMIPKit>.

## Contributing

**Code contributions are not accepted yet.** To offer the core under another
licence, the project must hold every right to its code, and that takes a
contributor agreement that is not written yet. Until it exists, nothing
written by someone outside the project is merged, in any folder; a sign-off
on a commit says where code comes from, and does not give that permission.

Reports of bugs and ideas are not code, and are welcome: open an issue.
[`CONTRIBUTING.md`](CONTRIBUTING.md) has the rule and how the repository
works.

## Security

A vulnerability is reported in private, never in an issue:
[`SECURITY.md`](SECURITY.md).

## Documentation

The decisions behind the design, each with its reasons, are in
[`docs/decisions/`](docs/decisions/README.md). What changes is in
[`CHANGELOG.md`](CHANGELOG.md).

How to run the server, and every setting of its configuration file, is in
[`docs/configuration.md`](docs/configuration.md).

The contract a plugin is written against is the package `kmipkit-plugin`.
[`docs/contract.md`](docs/contract.md) describes it for a vendor, and its
code has the exact text: `cargo doc --no-deps -p kmipkit-plugin --open`.
Version 0.1 is closed: a change to it takes a written decision
([decision 0009](docs/decisions/0009-contract-0-1-is-closed.md)).
[`docs/contract-notes.md`](docs/contract-notes.md) says what changed in it
on the way, and why.

The software plugin keeps the keys in the server itself, sealed with a
master key that lives in a file. It is not an HSM:
[`docs/plugin-software.md`](docs/plugin-software.md) says what it does
not protect, before anything else.

The catalogue, where the server keeps what it knows of every object, is
PostgreSQL behind an interface. [`docs/catalogue.md`](docs/catalogue.md)
describes its tables, its settings and how to run its tests, which need a
PostgreSQL. [`docs/objects.md`](docs/objects.md) has what an object is
made of, the attributes the server keeps of it, how each version of KMIP
is told them, and the states of an object. [`docs/crypt.md`](docs/crypt.md)
has how a client encrypts and decrypts with a key, and what it is answered
when it may not. [`docs/performance.md`](docs/performance.md) has what was
measured.
