# Mercalli Labs: ledger roots

Mercalli Labs keeps an independent, tamper-evident record of how the internet's
key services behave. Each of our ledger hosts keeps its own hash-chained
ledger. This repository holds what each host publishes about its ledger once a
day: a signed statement of a Merkle root over that day's records, with two
independent timestamps.

The hosts write these files themselves. A file here is never changed after it
is published, with one exception: an OpenTimestamps proof (`.ots`) starts as
pending and is replaced once by the confirmed version after a Bitcoin block
includes it.

A second copy of every file is kept at another provider, at the same paths:

    https://mercallilabs-roots.s3.ca-east-006.backblazeb2.com/<path>

This repository's git history is part of the evidence. Force pushes and
branch deletion are blocked, and every commit is signed.

## Layout

| Path | What it is |
| --- | --- |
| `<chain_id>/YYYY/MM/DD.json` | The daily statement for that UTC day |
| `<chain_id>/YYYY/MM/DD.ots` | OpenTimestamps proof of `DD.json`, anchored in Bitcoin |
| `<chain_id>/YYYY/MM/DD.tsr` | RFC 3161 time-stamp token for `DD.json` |
| `<chain_id>/YYYY/MM/DD-snap-HHMMSS.json` | An extra statement made during the day, for example when a major incident starts, with its own `.ots` and `.tsr` |
| `freetsa-root-ca.crt` | Root certificate of the time-stamp authority |

Both timestamps are over the SHA-256 of the statement file exactly as
published, so standard tools work on the files directly.

## Host keys

Each host signs with its own Ed25519 key. These keys were first published
here on 2026-12-17:

| Chain | Ed25519 public key |
| --- | --- |
| `host-a` | `c802e1012614ca0b57ad248c3b118177b2de02922ab88427a46da169085ebe03` |
| `host-b` | `8e37e4a6f1dc60c589b48e32c8781ad4dee6d12ac7e8c7e0b48bee841971712f` |

A statement's `key_fingerprint` is the SHA-256 of the 32-byte public key.

## Checking a statement with standard tools

```sh
# OpenTimestamps (https://github.com/opentimestamps/opentimestamps-client)
ots verify -f host-a/2026/12/21.json host-a/2026/12/21.ots

# RFC 3161
openssl ts -verify -data host-a/2026/12/21.json -in host-a/2026/12/21.tsr \
  -CAfile freetsa-root-ca.crt
```

The time-stamp authority is [FreeTSA](https://freetsa.org). Its root
certificate here has SHA-256 fingerprint
`A6:37:9E:7C:EC:C0:5F:AA:3C:BF:07:60:13:D7:45:E3:27:BB:BA:A3:8C:0B:9A:F2:24:69:D4:70:1D:18:AA:BC`
and is valid until 2041.

## Checking one record

[`verify_record.py`](verify_record.py), in this repository, checks that a
record is included in a published statement using only public data. It
depends on nothing else of ours (only `cryptography`, `rfc8785` and the
`openssl` command), so you can read all of it first. This copy is part of the
signed history here, and its SHA-256 is in `verify_record.py.sha256`. The
same file is in the open-source node repository,
[mercalli-node](https://github.com/Mercalli-Labs/mercalli-node), where its
tests are.

```sh
git clone https://github.com/Mercalli-Labs/roots
cd roots
shasum -a 256 -c verify_record.py.sha256
uv run verify_record.py record-proof.json --from . \
  --public-key c802e1012614ca0b57ad248c3b118177b2de02922ab88427a46da169085ebe03
```

It recomputes the record's hash, fetches the day's statement and proofs from
this repository or the second copy, and checks the host's signature, the
Merkle inclusion proof, the RFC 3161 token (with `openssl`) and the
OpenTimestamps proof against Bitcoin block headers. Anything it cannot check
it reports as not checked, never as passed. A record proof
(`record-proof.json`) is made from the ledger with
`mercalli-node verify --record <seq> --chain <chain_id>`.

## The statement

A statement file is the [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785)
canonical JSON of:

```json
{
  "format": "mercalli-anchor/1",
  "public_key": "<host Ed25519 public key, hex>",
  "signature": "<Ed25519 signature over the canonical JSON of statement, hex>",
  "statement": {
    "version": 1,
    "chain_id": "host-a",
    "day": "2026-12-21",
    "kind": "daily",
    "first_seq": 1001,
    "last_seq": 2440,
    "record_count": 1440,
    "root": "<Merkle root, hex>",
    "last_hash": "<record_hash of last_seq, hex>",
    "previous_root": "<root of the previous daily statement, hex>",
    "key_fingerprint": "<SHA-256 of public_key, hex>",
    "tree": "rfc6962-sha256"
  }
}
```

A snap statement (`"kind": "snap"`) also has `created_at` and `reason`, and
covers the records written since the latest daily statement.

- **Which records.** A daily statement covers the records that follow the
  previous daily statement, in sequence order, up to the last record observed
  before the end of that UTC day. A record written after its day was anchored
  goes into the next day's statement, so every record is in exactly one daily
  statement and the sequence ranges never overlap or skip.
- **The tree.** [RFC 6962](https://www.rfc-editor.org/rfc/rfc6962) Merkle
  tree with SHA-256: a leaf is `SHA-256(0x00 || record_hash)` and an inner
  node is `SHA-256(0x01 || left || right)`, over the 32-byte record hashes in
  sequence order. A day with no records has `record_count` 0 and the root
  `SHA-256("")`.
- **The chain of roots.** `previous_root` names the root of the previous
  daily statement, so the daily roots form a chain from each host's first day.
- **Record hashes.** Each record's `record_hash` is the SHA-256 of its RFC
  8785 canonical JSON, excluding `record_hash` itself.

The days before daily anchoring started were anchored one by one, in order,
when it started. Their timestamps show when that was, not the day each one
covers.

## What comes next

We plan to move to a [C2SP tlog-tiles](https://c2sp.org/tlog-tiles)
transparency log with outside witnesses. Statements already published here
will stay here.
