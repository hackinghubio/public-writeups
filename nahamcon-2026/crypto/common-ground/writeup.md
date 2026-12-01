# Common Ground — Writeup

## Intended solution

1. **Read the keygen.** Each batch prime is `p_i = h_i·2^298 + s`, where the 298 low bits `s`
   are shared but unknown. Each `q_i` is a fresh 256-bit prime. Pairwise GCD, Fermat and ECM
   (on a 256-bit factor) all fail.
2. **Turn it into a lattice.** Mod `2^t`, `N_i ≡ s·q_i`, so `q_i ≡ q_0·N_i·N_0⁻¹ (mod 2^t)`.
   The vector `(q_0, …, q_{k−1})` (~2^256 per entry) lies in the lattice spanned by
   `(1, N_1/N_0, …, N_{k−1}/N_0 mod 2^t)` and `2^t·e_i`, which has determinant `2^{t(k−1)}`.
   LLL finds it once `t > 256·k/(k−1)`. This is implicit factoring
   (May–Ritzenhofen 2009, with the Faugère–Marinier–Renault lattice).
3. **Notice you need all 8 batch keys.** With `t = 298`, `k = 7` is just below the bound and `k = 8` is just above it.
4. **Filter out the legacy keys.** Two of the ten moduli are ordinary balanced RSA keys that are
   shuffled in. Putting all ten into the lattice fails, so players try the `C(10,8) = 45` subsets
   (each one is a single LLL, in milliseconds).
5. Factor the escrow device's key and decrypt.

### Difficulty tuning (measured, 20 trials each)

| Shared bits `t` | 7 keys | 8 keys |
|---|---|---|
| ≤ 292 | 0/20 | 0/20 |
| 296 | 0/20 | 20/20 |
| **298 (shipped)** | **0/20** | **20/20** |
| 300 | 19/20 | 20/20 |

BKZ gave the same results as LLL in every case. The bound is sharp, so tuning is about
`t` and `k`, not reduction strength. At 298 there are about 2 bits of margin on each side.
The shipped `output.txt`, and 10 fresh regenerations, all solve with the reference solver.

**Knobs:** to make it harder, drop the shared bits to 296 (the 8-key case is still 20/20 but has no
margin), or add more legacy decoys. To make it easier, set `CACHED = 300` and players can
get by with 7 keys and less care.