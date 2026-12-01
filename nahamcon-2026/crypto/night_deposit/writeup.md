# Night Deposit - Writeup

## The bug

Notes are Pedersen commitments `C(v, r) = v*G + r*H`. They are additively homomorphic:

```
C(v1, r1) + C(v2, r2) = C(v1 + v2, r1 + r2)
```

therefore the server can check a transaction without seeing any amounts:

```python
sum(inputs) - sum(outputs) == identity
```

That proves `sum(v_in) == sum(v_out) (mod n)`, where `n` is the curve's group order. It does not prove that each output value is a small non-negative integer. A value `v = n - x` is exactly like `-x`.

`withdraw` does check `0 <= v < 2**64`, but only at redemption time. A "negative" note can be created and parked in the pool without ever being redeemed, this where the things went wrong !
## Exploit

Start with one note of `v0 = 100`, blinding `r0`. Create two outputs:

- `A = C(2_000_000, r1)` r1 is random
- `B = C((100 - 2_000_000) mod n, r2)` with `r2 = (r0 - r1) mod n`

Then `A + B = C(100 + n, r0) = C(100, r0)` because `n*G = identity`. The balance check passes, and the pool now holds a note worth 2,000,000 that never existed.

Withdraw `A` (value is in range, so it is accepted), then call `flag`. Note B can't be withdrawn (out of range), and it doesn't need to be.

## Solver

```python
import json, socket, sys
from server import *      # EC helpers from the provided server.py

s = socket.create_connection((sys.argv[1], int(sys.argv[2])))
f = s.makefile("rw")
while True:
    l = f.readline()
    if l.startswith("{"):
        info = json.loads(l); break

c0, v0, r0 = info["your_note"], info["value"], info["blinding"]
v1 = 2_000_000
v2 = (v0 - v1) % N
r1 = 2004 # Just a random number
r2 = (r0 - r1) % N
o1, o2 = enc(commit(v1, r1)), enc(commit(v2, r2))

def send(o):
    f.write(json.dumps(o) + "\n"); f.flush()
    return f.readline().strip()

print(send({"op": "transfer", "inputs": [c0], "outputs": [o1, o2]}))
print(send({"op": "withdraw", "note": o1, "value": v1, "blinding": r1}))
print(send({"op": "flag"}))
```

```
python3 solver.py <ip> <port>
```
