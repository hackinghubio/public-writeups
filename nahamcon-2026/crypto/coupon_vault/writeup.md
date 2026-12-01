# Coupon Vault's writeup


## Challenge summary

We connect to a service that issues one signed "coupon" worth 1 credit
per connection. A coupon can be redeemed for credits, but every
redeemed signature is remembered so it can't be spent twice. The flag
costs 2 credits, so a single coupon isn't enough so we've got to find a way to redeem the same coupon twice.

```
Commands:
  redeem <coupon_msg_hex> <signature_hex>   - redeem a coupon for 1 credit
  balance                                   - show your current credits
  buy_flag                                  - spend 2 credits for the flag
  quit                                      - disconnect
```

We're given the server source, `server.py`, and a python Ed25519
implementation, `ed25519.py`.

## Reading the source

`server.py` handles reuse like this:

```python
if sig_bytes in used_signatures:
    print("[!] This exact signature has already been redeemed.")
    continue

try:
    ed25519.verify(sig_bytes, msg, pk)
except Exception as e:
    print(f"[!] Signature invalid: {e}")
    continue
...
used_signatures.add(sig_bytes)
credits += value
```
The anti-replay check is a membership check on the bytes of the signature. It assumes that a given message under a
given key has exactly one valid signature, well this is the thing, if we can produce a second signature that Ed25519 still accepts as valid for the same coupon message we get the job done.


## Finding the bug in the verifier

An Ed25519 signature is a 64-byte string `R || S`, where `R` is a
curve point and `S` is a scalar. Verification checks whether:

```
S*B == R + H(R || A || M)*A
```

where `B` is the base point, `A` is the public key, and `H` is
SHA-512 reduced into a scalar.

This equation is checked **mod L**, where `L` is the order
of the base point `B`. That means if `S`
is a valid solution, so is `S + L`, `S + 2L`, and so on. Scalar multiplication by `B` only cares about the scalar modulo `L`.

RFC 8032 requires implementations to reject any signature where `S >= L`:

This is what went wrong in this custom implementation (`ed25519`)

```python
def verify(s, m, pk):
    ...
    R = decodepoint(s[0:b // 8])
    A = decodepoint(pk)
    S = decodeint(s[b // 8:b // 4])
    
    # if S >= l:
    #     raise ValueError("signature S should be less than L)")
    h = Hint(encodepoint(R) + pk + m)
    sB = scalarmult(B, S)
    hA = scalarmult(A, h)
    rhA = edwards(R, hA)
    if sB != rhA:
        raise ValueError("signature does not pass verification")
    return True
```

given any valid signature `(R, S)`, the pair `(R, S + L)` is
also a valid signature for the same message and key although different.

## The exploit

1. Connect and get the coupon message and its signature.
2. Redeem the original signature once means you get +1 credit.
3. Compute `S' = S + L` on the signature's scalar half, re-attach the
   same `R`, and redeem that, you will get +1 credit again, because the byte
   string is new and `used_signatures` doesn't recognize it.
4. `buy_flag` now that we have 2 credits.

```python
L = 2 ** 252 + 27742317777372353535851937790883648493
sig_hex = 'signature_goes_here'
sig = bytes.fromhex(sig_hex)
R, S = sig[:32], sig[32:]
S_int = int.from_bytes(S, "little")
S2_int = (S_int + L) % (2 ** 256)
sig2 = R + S2_int.to_bytes(32, "little")
sig2_hex = sig2.hex()

coupon_msg = 'coupon_message_goes_here'
coupon_msg_hex = coupon_msg.encode().hex()

print(f"Coupon message : {coupon_msg}")
print(f"Coupon message (hex) : {coupon_msg_hex}")
print(f"Original signature : {sig_hex}")
print(f"Modified signature : {sig2_hex}")
```