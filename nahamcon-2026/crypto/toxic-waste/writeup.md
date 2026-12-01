# Toxic Waste — Writeup

## The scheme

A withdrawal batch commits to `f` with `C = [f(tau)]_1`. On the domain `D = {omega^0..omega^15}`
(16th roots of unity in `F_r`), `f(omega^i)` is payout `i`. The contract:

- debits `16 * f(0)` via one KZG opening of `C` at `z = 0`;
- pays each slot `f(omega^i)` after a KZG opening at `omega^i`, each capped at `MAX_SLOT = 10 ETH`.

The "soundness" argument: for `deg f < 16`, `sum_i f(omega^i) = 16 * f(0)` (the sum of a polynomial
over all n-th roots of unity picks out `n` times the constant term, for degree `< n`). So payout == debit,
and the contract only holds SRS powers `[tau^0]..[tau^15]`, which bounds the committable degree to 15.

## The bug (toxic waste)

The powers-of-tau ceremony was run to **`tau^16`**, and the deployer passed the entire ceremony array
to the constructor. The contract copies only the first 16 into storage — but the constructor **calldata**
still contains `[tau^16]_1`, and calldata is on-chain forever. The one power that is supposed to be
impossible to have is sitting in the deploy transaction.

## Intended solution

1. **Find the deploy transaction** of the bridge and ABI-decode the constructor's `ceremony` array.
   Extract `[tau^16]_1` (element 16). Now you hold a degree-16 SRS.
2. **Pick a degree-16 polynomial** that breaks the identity:
   `f(x) = t + (A - t) * x^16`.
   On the domain `x = omega^i`, `x^16 = 1`, so `f(omega^i) = A` (every slot pays `A`). But `f(0) = t`.
   Choose `A = pot / 16` (so `16*A` drains the whole bridge) and `t` tiny (so the debit `16*t` is near zero).
3. **Commit and open.** `C = [f(tau)]_1` needs `[tau^16]_1`. Build KZG openings `pi_z = [(f(x)-f(z))/(x-z)]_1`
   for `z = 0` and each `z = omega^i`, all using the full 17-power SRS.
4. **Deposit** `16*t` to cover the debit, call `withdrawBatch`, and the bridge pays out `16*A = 100 ETH`.

