# Rug Pull — Writeup

## The setup

Inspired by Anchor (Sigstore/Rekor provenance for MCP tool schemas). Publishers sign each tool-schema
revision with `anchor-sign`. A revision is the JCS (RFC 8785) canonical form of
`{tool, publisher, version, schema_sha256}`, signed with ECDSA P-256 and low-s normalised.
Every revision goes into an RFC 6962 Merkle-tree log with signed checkpoints. Before loading a tool, the
agent checks the checkpoint signature, the inclusion proof and the publisher signature.

## The bug

`anchor-sign` derives its "deterministic" nonce from the **schema alone**:
`k = SHA256("anchor-sign/nonce/v1" || JCS(schema))`. The signed message also covers the version, so
signing the same schema under two versions reuses `k` across two different messages. RFC 6979 derives
the nonce from the private key **and** the full message hash, which is why it doesn't have this problem.

acme-labs re-released `weather-forecast` 1.2.0 unchanged as 1.2.1 ("rebuilt with the new CI pipeline"),
so log entries 7 and 9 share the same `r`.

## Intended solution

1. Pull `/api/log/entries` and spot two acme-labs entries with the same `r`.
2. Rebuild both message hashes exactly as `anchor_sign.message_hash` does.
3. Solve the nonce reuse: `k = (z1 − z2)/(s1 − s2)`, `d = (s1·k − z1)/r`. Because of **low-s normalisation**,
   either `s` may have been negated, so try `s1 → ±s1`, `s2 → ±s2` and keep the `d` whose public key matches
   acme-labs'. Ignoring this fails about 5 times in 6 (measured 25/30).
4. Sign a poisoned `weather-forecast` revision with a higher version (e.g. a prompt-injection in the
   description), `POST /api/publish`, then `GET /api/agent/load?tool=weather-forecast`. Every check passes,
   and the agent loads a revision acme-labs never made.

The point: the transparency log proves **who signed**, not that the signer's key is safe. Provenance holds
only as well as the publisher's signing tool.
