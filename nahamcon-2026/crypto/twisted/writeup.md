# Twisted — Writeup

## Intended solution

1. **Think about the twist.** An x-only ladder accepts any `x ∈ F_p`. Half of all x's lie on the quadratic twist,
   where the ladder computes the scalar multiple too. The curve is safe, but its twist order is
   `2p + 2 − 4q = 8 · 5 · 1697 · 1709 · … · 3889`: 22 primes under 4096, plus 5. It's completely smooth.
2. **Get each residue.** For each odd prime `r`, find a twist point `R` of order `r` (`R = (N'/r)·x` for a random x), ping it, and
   brute-force `j ≤ r/2` with `HMAC(x(jR)) == tag` (differential additions, ~2,000 steps). That gives `k ≡ ±a_r (mod r)`.
3. **Resolve the signs (the hard part).** x-only can't tell `k` from `−k`, so 23 residues leave
   2²² sign patterns. Ping a point of order `r₀·r_i`. Of the 2 patterns that remain up to global sign, only one matches.
   That's 22 more queries, for **45 in total against a budget of 48**.
4. **Combine.** CRT gives `k ≡ ±K (mod M)` with `M ≈ 2^253 < q`. Test `±K + t·M` against the public key and decrypt.

**Traps (both of them bit the reference solver during testing):**
- A point killed by `r₀·r` doesn't necessarily have order *exactly* `r₀·r`. For `r = 5`, about 1 in 5 random points
  lands in the order-`r₀` subgroup, both signs then "match", and the final key is wrong half the time. Players must check that
  `(order/rᵢ)·R ≠ ∞` for every prime.
- RFC 7748 writes the ladder with `a24 = (A − 2)/4` in `z₂ = E·(AA + a24·E)`. Using `(A + 2)/4` there gives silently wrong results.

**Alternative route (also fine):** 23 queries, then a meet-in-the-middle over the 2²² sign patterns on the real curve
(two tables of 2¹¹ points). It needs full point arithmetic rather than x-only, so it's still hard. Trying all 2²² candidates
one ladder at a time (~2 ms each in Python) takes hours, so the budget pushes players toward one of these two routes.

### How the curve was built

Random curves with a smooth twist essentially never occur, so the curve was constructed with complex multiplication.
For `By² = x³ + x` (Montgomery, A = 0, j = 1728) with `p = a² + b²`, the curve/twist orders are
`(a ∓ 1)² + b²`. Pick the twist order first as `8 · 5 · ∏rᵢ` (rᵢ ≡ 1 mod 4), write it as a sum of two squares via
Gaussian integers, and search sign choices until `p` and `q` are both prime. Two constraints showed up during the search:
- The factor 8 (not 4) keeps `q` odd.
- 5 must divide the twist order, otherwise 5 always divides `q`.
