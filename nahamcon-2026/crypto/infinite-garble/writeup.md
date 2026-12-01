# Infinite Garble — Writeup

## Intended solution

IGE: `p_i = D(c_i ⊕ p_{i−1}) ⊕ c_{i−1}`, with `iv = c_0 ‖ p_0` (OpenSSL layout).

1. **Find the oracle.** Login returns `invalid padding` and `invalid token` as separate errors.
2. **Why CBC tooling fails.** Flipping the previous ciphertext block also changes the
   input to `D` for the next block, so the target block is garbled and so is everything after it.
3. **Build a decryption box from the IV.** The IV is supplied by the player. Send `iv = (mask, R)` and one
   block `W ⊕ R`. The server sees `p = D(W) ⊕ mask`, so the standard byte-by-byte attack on
   `mask` recovers `D(W)` for any chosen `W`. Each call costs ~2,050 queries.
4. **Spot the cheap forgery.** `{"role":"guest",` is exactly one block, and `admin` is the same
   length as `guest`. Only block 1 has to change. Keep `c_2…c_n`, which keeps the `sid` intact
   without ever decrypting it.
   - Block 2 must still decrypt to `p_2`. Players register an 8-character name so that `p_2 = "user":"xxxxxxxx`
     is fully known. Then `c_1' = D(c_2 ⊕ p_1') ⊕ p_2`, which is **one D-box call**.
   - Block 1 needs a new IV with `D(c_1' ⊕ y_0') ⊕ x_0' = p_1'`. The real token already gives
     one D value for free, `D(c_1 ⊕ y_0) = p_1 ⊕ x_0`. So set `y_0' = c_1' ⊕ c_1 ⊕ y_0` and
     `x_0' = p_1 ⊕ x_0 ⊕ p_1'`. **No extra queries.**
5. Submit the forged token and get the flag.

### Why the budget is 3,200 (measured and simulated)

| Approach | Mean queries | Fits in 3,200 |
|---|---|---|
| **One D-box call + free IV (intended)** | ~2,050 | ~100% (50/50 live runs; max seen 2,842) |
| Two D-box calls (no free-IV trick) | ~4,100 | 1.4% |
| Decrypt token, then forge every block | ~14,400 | 0% |

The two insights players need are "you don't have to decrypt" and "you already have a D value for the IV".
The budget allows exactly that and nothing looser. Each connection gets a new key and `sid`, so a
failed attempt can't be resumed, but players can always reconnect.

**Knobs:** set `MAX_LOGINS` to 5,000 if you want the two-call approach to pass too (it becomes medium-hard).
2,800 tightens it further, but then about 1% of intended solves fail through bad luck.

## Notes for infra

- Queries are adaptive, so a solve is about 2,000 sequential round trips. At 50 ms RTT that's ~100 s,
  well within the 600 s session timeout. Locally it takes 0.3 s.
- Username is restricted to `[a-z0-9]{1,16}` and JSON is built with `json.dumps`, so there's no injection shortcut.

