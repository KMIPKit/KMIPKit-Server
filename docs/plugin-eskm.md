# The ESKM plugin

**It is a demonstration.** It keeps the keys of the server in a Utimaco ESKM
through the REST interface of the appliance, to show a plugin over an
interface that is not KMIP. **For an ESKM that matters use the
[KMIP bridge](plugin-kmip.md)**, which does more: it encrypts, with an IV,
makes MACs, keeps the state of a key in both, and takes longer data.

**It was not tried with a real ESKM.** It was written from two documents of
Utimaco: the *RESTful API Reference* (document 2021-0056, version 8.50.0) and
the *User Guide* (document 2021-0046, version 8.54.0). The ESKM of its tests
is a program of this repository, written from the same documents, so it shows
that the plugin does what they say and not that an ESKM does.

> **An ordinary RSA pair has a private key that may leave the ESKM.** The
> server takes *Extractable* as true when a client does not say it, so a plain
> *Create* or *Create Key Pair* makes in the ESKM a key marked as exportable.
> **Whoever has the password of the user of the plugin can take it out through
> this same interface**, without this server and without a line in its audit
> trail.
>
> Ask for `Extractable: false`. An AES key is then made, and does not leave.
> **An RSA pair is then refused** (*Unsupported Cryptographic Parameters*) and
> nothing is left in the ESKM: by the reference, it gives the public key only
> of a pair that may be exported, and without the public key there is no pair.
> The plugin never makes a key exportable that was not asked for so. For a
> pair that must not leave, use the KMIP bridge.

## What was tried, and what was not

| | Tried, with the fake ESKM of the tests, in the continuous integration | Not tried |
|---|---|---|
| Appliance | None | **Any ESKM**, of any version |
| Contract | The whole checker, with its endurance part and an ESKM that goes away and comes back, in the process | Through the socket with short deadlines: [see below](#the-checker) |
| Keys | AES of 128, 192 and 256 bits, made and brought; RSA of 2048, 3072 and 4096 bits | How an ESKM writes the bytes of a key |
| Signatures | *PKCS1 v1.5* and *PSS* with SHA-256 and SHA-512, verified by OpenSSL | The salt and the mask an ESKM uses for *PSS* |
| From a client of KMIP | Create, Register, Get, Create Key Pair, Sign, Signature Verify, Destroy, and the journal when an answer is lost | |
| What goes wrong | A wrong password, the certificate of another authority, silence, a connection that is cut before and after the change, what is not JSON, an answer that does not end, a name that is taken, a wrong signature | The messages of a real ESKM, and a user it locks |
| systemd | | The unit |

## What it does

| What | Kinds |
|---|---|
| Creates keys | AES of 128, 192 and 256 bits |
| Imports keys, and gives those that may leave | The same |
| Makes pairs | RSA of 2048, 3072 and 4096 bits, whose private key may leave the ESKM |
| Signs | RSA with *PKCS1 v1.5* and *PSS*, SHA-256 and SHA-512: the data, up to 1536 bytes. Each signature is verified here before it is given |
| Verifies signatures | With OpenSSL, as [the software plugin](plugin-software.md#what-it-signs-with) |
| Gives random bytes | Those of the ESKM |

**It does not encrypt nor decrypt.** The interface has CBC and ECB and no way
to give an IV, so every message of a key would go with the same one; and it
encrypts only with keys that may leave the appliance.

What else it does not do, and why:

| What | Why |
|---|---|
| Sign a digest, or long data in pieces | The ESKM hashes what it signs, and takes it whole |
| Sign more than 1536 bytes | The reference gives a limit of 2048 and does not say if it is before or after the base64 in which data travels. This is the smaller of the two |
| *PSS* with a salt that is not as long as the hash | The interface does not let one choose. A signature that does not verify with what was asked is not given |
| *Register* or *Get* of an RSA key | The documents do not say well enough in which format. It is not guessed |
| MACs | The only kind there is uses SHA-1, and not in the FIPS mode |
| List its keys | It is not asked for. The server finds a key by its name |
| States | The server keeps them, and does not use a key that is not *Active* |

## Where a key is

The name of a key in the ESKM is `kmipkit-` and its *Unique Identifier*. It is
owned by the user of the plugin, and other tools of the ESKM see it too.
**Do not rename, rotate or delete it there**: the server would not find it, or
would sign with another key, and the plugin would refuse the signature.

## In the ESKM

1. **Turn on its REST server**, and in its settings **the key and crypto
   operations**. Without the second the plugin does not open, and says so.
2. **Give the REST server a certificate of your own authority**, with the name
   or the address the plugin will use. The plugin always verifies it, and no
   setting turns that off. TLS is 1.2 or later.
3. **Make a local user for this plugin**, that nobody else uses and that has
   no keys.

**An ESKM may lock a user after some wrong passwords.** When the plugin opens
it asks once, and the server does not ask again until it is started again. But
if the password is changed while the server runs, each call is one more wrong
login: **stop the server before you change it**, write the file, and start the
plugin and then the server.

## Settings

The block `plugin.settings` of the configuration of the server
([`configuration.md`](configuration.md#a-plugin-in-another-process)). A name
that is not here is an error, and so is a value out of its range.

| Setting | Default | Range | What it is |
|---|---|---|---|
| `host` | none: it must be given | a name or an address | Where the ESKM is |
| `port` | 8443 | 1 to 65535 | The port of its REST server |
| `server_name` | `host` | a name or an address | What its certificate must say |
| `server_ca_file` | none: it must be given | a path from the root | The authorities that may have signed its certificate, in PEM. No other is trusted, not even those of the system |
| `user` | none: it must be given | a text with no `:` | The user of the ESKM |
| `password_file` | none: it must be given | a path from the root | The file with its password, in one line, of the user of the plugin and mode 0600. It is read when the plugin opens |
| `connections` | 8 | 1 to 256 | How many calls it takes at the same time, each with a connection of its own |

The password is never in the settings, in a log, in an error nor in the
address that is asked for.

## Installing it

Linux with systemd, and the server as in
[`installation.md`](installation.md#with-systemd), which makes the group
`kmipkit-plugin` and `/etc/kmipkit-plugin.env`.

```bash
cargo build --release -p kmipkit-plugin-eskm
sudo install target/release/kmipkit-plugin-eskm /usr/local/bin
sudo install --mode 644 plugins/kmipkit-plugin-eskm/systemd/kmipkit-plugin-eskm.service /etc/systemd/system
sudo useradd --system --gid kmipkit-plugin --shell /usr/sbin/nologin kmipkit-plugin-eskm
sudo install --directory --owner kmipkit-plugin-eskm --mode 700 /etc/kmipkit-plugin-eskm
sudo install --mode 644 eskm-ca.pem /etc/kmipkit-plugin-eskm/ca.pem
sudo install --owner kmipkit-plugin-eskm --mode 600 /dev/stdin /etc/kmipkit-plugin-eskm/password   # type it, Enter, Ctrl-D
```

**The unit lets the plugin reach no address.** Say which with
`sudo systemctl edit kmipkit-plugin-eskm`:

```ini
[Service]
IPAddressAllow=192.0.2.10
```

In `/etc/kmipkit-server/server.yaml`:

```yaml
plugin:
  name: eskm
  process:
    socket: /run/kmipkit-plugin-eskm/plugin.sock
    user_id: 988    # what id -u kmipkit-plugin-eskm says
  settings:
    host: 192.0.2.10
    server_ca_file: /etc/kmipkit-plugin-eskm/ca.pem
    user: kmipkit
    password_file: /etc/kmipkit-plugin-eskm/password
```

Start the plugin, and then the server.

## Trying it

### With a real ESKM

**With a user that has no keys**: it makes keys and destroys them. Write a file
with the block `plugin`, and the program instead of the socket:

```yaml
plugin:
  name: eskm
  program: target/debug/kmipkit-plugin-eskm
  settings:
    host: eskm.example.com
    server_ca_file: /home/me/eskm/ca.pem
    user: kmipkit-test
    password_file: /home/me/eskm/password
```

```bash
cargo build -p kmipkit-server -p kmipkit-plugin-eskm
target/debug/kmipkit-server check-plugin eskm.yaml
```

A `program` is looked for from the folder of the file. Look in the ESKM
afterwards for keys that begin with `kmipkit-`.

### With no ESKM

```bash
cargo run -p kmipkit-plugin-eskm --example fake_eskm /home/me/fake-eskm
```

It says the `settings` for the plugin, and serves until it is stopped. It
protects nothing.

### The checker

Two of its checks may fail, and it is known why:

- **12, with an ESKM that gives the public key of a pair that must not
  leave**, against its reference. The checker can then make its pair, and asks
  to sign a digest too, which this interface cannot do. By the reference it
  makes no pair, and the check passes with a note that says so.
- **16 and 19, with `--endurance`**, which plays them through the socket.
  In 16 a creation is given a few milliseconds, which a request over TLS does
  not meet. The server then drops its connection with the plugin and makes
  another in the next `health`, for which the checker does not wait. In 19 the
  memory of the process grows from 2 to 4 MiB while its threads warm up, as much
  with 24 keys as with 2793, and that may happen in each of the rounds that
  are measured. In the process of the checker, where the tests play them, both
  pass.

## What happens when

| What happens | What the client gets, and what to do |
|---|---|
| The ESKM is not there when the server starts | The server does not start, and says why |
| The certificate is of another authority or has another name; the user or the password is wrong; the key and crypto operations are off | The same. Nothing is asked again until the server is started again |
| The ESKM goes away while the server runs | *Protection Storage Unavailable*, until it is back |
| The answer to a creation or a destruction is lost | *Protection Storage Unavailable*. The journal looks in the ESKM for what was left, and settles it ([`journal.md`](journal.md)) |
| The ESKM does not answer | The call ends at its deadline (`plugin.timeout_seconds`). If it was a change, the server may drop its connection with the plugin and make another |
| The ESKM makes a key that is not the one asked for, or says that it did not save it | The key is deleted and the creation is refused |
| The answer is not JSON, or has more than 64 KiB | An error. If it was a change, the journal settles it |
| A signature does not verify | It is not given: *Unsupported Cryptographic Parameters* |

What the ESKM says in an error is not repeated in the log: the plugin writes
what it understood and the status.

## What only a real ESKM can answer

The documents do not say it, or not clearly. Whoever tries it, look here first:

- The text of its errors, and whether it comes inside JSON. The plugin looks
  for a few words in it, to know a key that is not there from one that may not
  leave.
- Whether it gives the public key of a pair that may not be exported.
- Whether it signs with a key that may not be exported.
- Whether the limit of 2048 bytes is before or after the base64.
- The salt and the mask of *PSS*.
- How it wants the bytes of an AES key that is imported.
- Whether it takes the length of a key as text, and a path with or without a
  slash at its end, as its examples have them.
- What it answers to a user that it has locked.
- How many connections it takes at the same time.
- What changed in the interface after version 8.50.
