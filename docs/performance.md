# Performance

The first measurement of the server, of 2026-12-23. **It is of one laptop,
with everything on it**: compare the rows with each other, and not with
another server.

## What was measured

- The server built in release, with the software plugin and `log_level:
  info`, and the PostgreSQL of the tests (`scripts/test-postgres.sh`:
  PostgreSQL 18 in a container of 512 MB, which writes to disk at each
  commit).
- `kmipkit-bench`, of KMIPKit at the commit the continuous integration
  uses, with TTLV over TLS. Each row is 5 seconds, after 1 of warm-up.
- The client, the server and PostgreSQL on one machine: an Intel Core
  i7-12700H with 20 threads and 7.6 GB, Linux under WSL 2. Other programs
  were running.

## One client, one request after another

| Operation | Operations/s | Median | 99 % below |
|---|---:|---:|---:|
| *Encrypt*, 64 bytes, AES-256-GCM | 461 | 2.13 ms | 3.11 ms |
| *Encrypt*, 1 KiB | 481 | 2.04 ms | 2.88 ms |
| *Encrypt*, 64 KiB | 384 | 2.58 ms | 3.34 ms |
| *Get* of an AES-256 key | 455 | 2.16 ms | 3.28 ms |
| *Create* of an AES-256 key | 99 | 10.04 ms | 12.21 ms |
| *Get*, with a new connection each time | 98 | 10.18 ms | 11.79 ms |

The cipher is not what takes the time: 1 KiB takes as long as 64 bytes. A
request reads its object from the catalogue and waits for its line of the
audit trail to be committed. A *Create* commits its intention, calls the
backend and commits its result ([`journal.md`](journal.md)).

## Several clients at once

*Get*, with a pool of threads. The two columns are two values of
`catalogue.idle_connections`.

| At once | 4, the default | 32 |
|---:|---:|---:|
| 1 | 478/s | 457/s |
| 4 | 1284/s | 1289/s |
| 16 | 1132/s | 1784/s |

- **More clients at once than `catalogue.idle_connections` is slower than
  fewer.** The server opens a connection to PostgreSQL for each request
  above them, and closes it after. Set it to how many requests you expect
  at once, and see that PostgreSQL allows as many connections.
- **The lines of the audit trail do go in groups.** In the run of the
  first column 53 273 lines of *Get* took 34 288 commits, most of them
  with one client, and in the second 42 227 took 15 784.

## What was not measured

- *Encrypt* with several clients at once: `kmipkit-bench` does not. It
  goes the same way as a *Get* that changes nothing.
- *Decrypt*, data in several requests, and a key with *Usage Limits*,
  which has one more transaction and makes those who use it wait for each
  other.
- A batch of 100, which the tool tries and the server refuses
  (`limits.max_batch_items` is 64).
- Anything on machines apart, or for longer than some seconds.

## To measure it again

Start the server ([`configuration.md`](configuration.md)) with
`limits.max_connections_per_client: 64` and a client that may do *Create*,
*Activate*, *Get*, *Get Attributes*, *Encrypt*, *Revoke* and *Destroy*.
Then, in a checkout of KMIPKit:

```bash
cargo run --release -p kmipkit-bench -- run --host 127.0.0.1 --tls-port 5696 \
  --wires ttlv-tls --concurrency 1,4,16 --server-name localhost \
  --ca clients-ca.pem --cert lab.pem --key lab.key --output report.md
```
