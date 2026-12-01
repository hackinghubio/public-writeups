# Tick Tock — Writeup

## Intended solution

1. **Spot the leak.** The ladder really does constant work *per step*, but it
   runs `k.bit_length()` steps. So the reported `took_us` is
   `1187 + 37·bitlen(k) + U[0,37)`. The timing doesn't show which bits are set,
   only how many leading zeros `k` has.
2. **Recover the timing model.** Players see the constants in the handout, but
   on remote they still have to convert latency to a bit length. `floor((took - 1187) / 37)`
   gives `bitlen(k)` exactly, because jitter never crosses a step boundary.
3. **Collect.** There are 1024 signatures per connection, and the key is fresh on
   every connection, so signatures can't be pooled across reconnects. You can expect about
   125 signatures with `bitlen ≤ 253` (≥ 3 leaked bits, ~500 bits in total).
4. **Hidden Number Problem.** `k_i = s_i⁻¹·h_i + s_i⁻¹·r_i·d (mod n)` with
   `0 ≤ k_i < 2^{l_i}`. Build the standard HNP lattice. **Each column needs its own
   scaling by `2^{256-l_i}`** and centring at `2^{l_i-1}`, with an embedding row.
   LLL followed by BKZ-10…40 gives `d`.
5. **Check the sign.** `d` and `−d` share the public key's x-coordinate, so compare
   the full point.
6. Sign `give me the flag` and submit.

