# Class Action — Writeup

## The scheme

CSIDH over `p = 4 * 53 * 59 * ... * 113 * 317 - 1` (106 bits), starting curve `E0: y^2 = x^3 + x`.
A secret key is an exponent vector `e` in `[-2, 2]^16`, and the public key is `[l_1^e_1 ... l_16^e_16] * E0`,
written as the Montgomery coefficient `A`. Both parties derive `S = [a][b]E0` and the flag is AES-CTR
encrypted under `sha256(S)`.

## The bug

The key space is `5^16 ~ 2^37`. That's too large to brute force with isogeny walks (~46 years in Python),
but the class group action is **commutative**, so a meet-in-the-middle needs only `~2 * 5^8` curves.

## Intended solution

1. **Split the primes** into halves `L` and `R` (8 each). Since `A_alice = [a_L][a_R]E0`,
   `[a_L]E0 = [-a_R]A_alice`.
2. **Left side:** enumerate `[e_L]E0` for all `5^8 = 390,625` vectors, and store `A -> e_L`.
3. **Right side:** enumerate `[e_R]A_alice` for all `5^8` vectors, and look each `A` up in the left table.
4. **Combine:** a match gives `a = (e_L, -e_R)`. Check `[a]E0 == A_alice`, compute `S = [a]A_bob`, and decrypt.

Any match is enough, even if it isn't Alice's literal vector. Two vectors that send `E0` to the same curve
are the same ideal class, so they act identically on `A_bob`.

### What separates a fast solve from a slow one

- **Tree walk, not one action per key.** Enumerate depth-first with one prime per level. The children
  `e = +1, +2` (and `-1, -2`) cost one extra isogeny each, about 4 isogenies per node. Re-running a full action
  for every candidate is about 7× slower.
- **Cost-aware ordering.** The deepest level runs `5^7` times more often than the root, and a degree-317
  isogeny costs several times a degree-53 one. Put each half's expensive primes at the **root** and balance
  the halves by cost. That alone made the reference solve 3× faster.
- **Twist directions.** Negative exponents walk on the quadratic twist: take kernel points with
  `x^3 + A x^2 + x` a **non-square**. Getting this wrong produces curves that never meet.

### Why generic attacks don't win

`p ~ 2^106`, so random-walk/collision attacks on the isogeny graph and class-group-based approaches cost
around `p^(1/4) ~ 2^26` steps. That's well behind the MITM's `~2^19.6` isogenies.

### Measurements

| Approach | Cost |
|---|---|
| Tree-walk MITM, cost-ordered primes (reference) | 263 s on 2 cores |
| Tree-walk MITM, natural prime order | 789 s on 2 cores |
| MITM with one full action per key | ~61 min single-core |
| Brute force over `5^16` keys | ~46 years single-core |

Both reference runs recovered the same key and the flag. All 390,625 curves on each side were distinct.

**Correctness of `csidh.py`** (checked before generating): every codomain is supersingular (random points
on the curve and twist are killed by `p + 1`), the action commutes (`[a][b]E0 == [b][a]E0`), `[-a][a]E0 == E0`,
and the batched action matches single isogeny steps.

**Knobs:** `BOUND = 3` gives `7^16 ~ 2^45` keys and `7^8 = 5.7M` curves per side, which takes hours in Python,
so it's only worth doing if you expect C/Sage solvers. Adding primes raises `p` and the per-isogeny cost.