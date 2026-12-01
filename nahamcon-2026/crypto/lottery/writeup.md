# Lottery — Writeup

## Intended solution

1. **Know CPython's `random()`.** It builds a 53-bit float from two 32-bit outputs
   (`a>>5`, `b>>6`). `int(random()*32)` is exactly `a >> 27`, the top 5 bits of the
   first output. The second output is consumed but never seen. **Tools that assume one output
   per draw get every equation misaligned.**
2. **Voids still consume randomness.** A voided draw used both outputs. Drop its equations,
   but keep it in the alignment.
3. **Set up GF(2).** The unknowns are the 19,968 bits of the seeded state. Tempering and the twist are
   linear, so each visible draw gives 5 equations. That's 21,900 equations in total.
4. **Solve, and handle the leftover ambiguity.** Seeing only every other output caps how fast the rank
   grows: it is exactly `draws + 15,576` until the 19,937 maximum. Voids cost a few extra bits on top of that.
   The shipped instance has rank 19,930, so after setting aside the 31 harmless low bits of `mt[0]`
   there are 7 free bits, which means 128 candidate states. Try each one and keep the one whose
   key decrypts to `flag{`.
5. Load the state with `random.setstate`, replay 4,500 `random()` calls, then `randbytes(16)`, and decrypt.

### Measurements

| Check | Result |
|---|---|
| Draws needed for full rank (no voids) | 4,361 exactly (rank = draws + 15,576) |
| Shipped handout | rank 19,930, 128 candidates, solved in ~7 s |
| 10 fresh regenerations | 10/10 solved, 4 to 32,768 candidates, ≤ 8 s each |
| Naive model (one output per draw) | inconsistent system, fails |
| Voids removed from alignment | inconsistent system, fails |

**Note:** without the candidate enumeration, 3 of 10 regenerations decrypted wrong even though every
visible draw replayed correctly. The underdetermined step is real, and it's part of the challenge.
If you'd rather players skip it, remove the voids (`JAMMED = set()`). With 4,500 clean draws the
system is full rank and the solution is unique.

