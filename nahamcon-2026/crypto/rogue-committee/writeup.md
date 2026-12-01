# Rogue Committee — Writeup

## Intended solution

1. **Read the verifier.** A mint needs `e(σ, g2) = Π e(H(m), pk_i)`. There's no G2 add precompile, so the keys are
   never summed on-chain, but the aggregate key is still effectively `Σ pk_i`.
2. **Find the PoP flaw.** Every member's PoP signs the **same** fixed message (`"I am a committee member"`), not
   their own key. PoPs are therefore homomorphic just like keys: `pop_i = H(POP)·sk_i`.
3. **Collect the honest data.** Read the 4 `MemberRegistered` events to get each `pk_i` and `pop_i`.
4. **Forge a rogue member.** Pick `x` and register
   `pk_r = g2·x − Σ pk_i` with `pop_r = H(POP)·x − Σ pop_i`. The PoP check passes, and the committee
   key becomes `g2·x`.
5. **Sign alone.** Reimplement the contract's try-and-increment `hashToG1`
   (`keccak(dst ‖ m ‖ uint256 ctr) mod p`, even y), then send `σ = H(mintDigest)·x`, mint, and get the flag.

**Gotchas that make it hard:**
- G2 coordinates go to the precompile as `(x_imag, x_real, y_imag, y_real)`, the reverse of what py_ecc and most libraries use.
- Hash-to-curve has to match the contract bit for bit.
- The player has to work in both G1 and G2.

