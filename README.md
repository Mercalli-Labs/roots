# roots

Published evidence for the Mercalli Labs ledger: the public signing keys of each
observer host, and later the daily Merkle roots and their external timestamps.
This repository's git history is part of the evidence. Force pushes and branch
deletion are blocked, and every commit is signed.

## Signing keys

Each host keeps its own chain and signs a checkpoint of it every minute with an
Ed25519 key. These are the public keys, published on 2026-12-17 before either host
recorded anything.

| Host | Chain | Country | Provider | Ed25519 public key (hex) | SHA-256 fingerprint |
|---|---|---|---|---|---|
| host-a | host-a | US | DigitalOcean | `c802e1012614ca0b57ad248c3b118177b2de02922ab88427a46da169085ebe03` | `19b938b59a88a62ae6b5210a198ffa9685e7a93d22dca28fc8fc8ece192d73c8` |
| host-b | host-b | FR | Scaleway | `8e37e4a6f1dc60c589b48e32c8781ad4dee6d12ac7e8c7e0b48bee841971712f` | `9d5001a5e16aa62d75c2c9472b0c08938a01256b154cff19120450c4667bce3f` |

The fingerprint is the SHA-256 of the 32 raw key bytes. The site shows the same
keys on its ledger page. If a key here and a key there ever differ, trust this
repository's dated history and treat the difference as a problem to explain.

## Reading this repository

Daily roots will appear at `<chain_id>/YYYY/MM/DD.json`, with OpenTimestamps and
RFC 3161 proofs beside them. The verifier is the open mercalli-node project.
