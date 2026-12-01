# ROSy Outlook — Writeup

## The scheme

Blind Schnorr in BIP340 form. Per session: the mint sends `R = r·G`, the user blinds it to
`R' = R + a·G` (even y), computes `c = H_BIP0340/challenge(R'.x ‖ P.x ‖ m)`, sends `c`, gets
`s = r + c·d`, and outputs the coupon `(R'.x, s + a)`, a valid BIP340 signature on `m`.

## The bug

Sessions can be **concurrent**: you can open all 232 sessions and see every `R_i` before sending any
challenge. That is exactly the setting of the ROS problem, which Benhamouda, Lepoint, Loss, Orrù and
Raykova (EUROCRYPT 2021) showed can be solved in **polynomial time** once the number of sessions is
about the bit length of the group order.

## Intended solution

1. **Open all 232 sessions** and collect `R_0 … R_231`.
2. **Two candidates per session.** For each `i` and `b ∈ {0,1}`, blind `R_i` with a fresh `a_i^b`
   (even y), pick a message `m_i^b`, and compute `c_i^b`.
3. **Build the extra coupon.** Let `w_i = 2^i / (c_i^1 − c_i^0) mod n`. Set `R* = Σ w_i·R_i + a*·G`
   (even y) and `c* = H(R*.x ‖ P.x ‖ m*)`.
4. **Target.** `v = c* − Σ w_i·c_i^0 (mod n)`. If `v < 2^232`, write `v` in binary and send
   `c_i^{bit_i(v)}` in session `i`. Then `Σ w_i·c_i^{b_i} = c*`, so
   `s* = Σ w_i·s_i + a*` gives a valid signature `(R*.x, s*)` on `m*`.
5. **Grind, cheaply.** `n ≈ 2^256`, so `v < 2^232` happens with probability about 2⁻²⁴. Vary **only `m*`**.
   `R*` stays fixed, so each try is one SHA-256 (~0.7 µs in Python, ~11 s on one core). Re-blinding `R*`
   for each try costs an EC multiplication (~1.5 ms), which is about 7 hours, far past the 300 s limit.
6. **Redeem.** That's 232 session coupons plus the forged one: 233 coupons against 232 issued.
