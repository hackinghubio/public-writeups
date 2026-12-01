# Deja VM — Writeup


## Challenge Description

> A firmware analysis portal recovered from a decommissioned SmartPanel
> device serves a WebAssembly binary, a custom bytecode program, and an
> encrypted payload. Someone hid something inside a VM inside a VM.

---

## Environment Overview

All three artefacts are **static files** shipped in
`smartpanel-firmware.zip` — no running service required.

| File | Description |
|---|---|
| `maze.wasm` | WebAssembly binary — contains the custom VM and CA logic |
| `maze.bin`  | Custom VM bytecode program (206 bytes) |
| `flag.enc`  | XOR-encrypted flag ciphertext (18 bytes) |

---

## Memory Layout (inside WASM, 2 pages)

| Range | Content |
|---|---|
| `[0..15]` | CA cells (16 bytes, may hold **non-binary** values) |
| `[16..221]` | Bytecode program (206 bytes) |
| `[256..271]` | CA scratch buffer (one step) |
| `[320..337]` | Encrypted flag |
| `[512..]` | VM stack |
| `[640..657]` | Key output (built by `build_key` export) |

---

## Custom ISA Reference

Each instruction is **2 bytes**: `[opcode, operand]`

| Opcode | Mnemonic | Effect |
|---|---|---|
| `0x01` | `PUSH val` | Push immediate byte onto stack |
| `0x02` | `POP` | Discard top of stack |
| `0x03` | `ADD` | Pop b, a → push `(a+b) & 0xFF` |
| `0x04` | `XOR` | Pop b, a → push `a^b` |
| `0x05` | `LOAD addr` | Push `mem[addr]` |
| `0x06` | `STOR addr` | Pop → `mem[addr]` |
| `0x07` | `CA_STEP` | One Rule 110 iteration on `mem[0..15]` |
| `0x08` | `HALT` | Stop execution |

All arithmetic is **8-bit** (`i32.load8_u` / `i32.store8` in the WAT).

---

## Intended Exploit Path

### Step 1 — Discover the files

Download and unpack the challenge artefacts:

```bash
unzip smartpanel-firmware.zip -d artefacts
# artefacts/firmware/maze.wasm  maze.bin  flag.enc
```

### Step 2 — Decompile the WASM

```bash
apt install wabt   # or: pip install wabt is NOT enough, use apt/binary release
wasm2wat maze.wasm -o maze.wat
```

Read `maze.wat`. Three exports:

- `mem`       — linear memory (start here: the data sections show what is baked in)
- `run_vm`    — executes the custom VM bytecode found at `mem[16]`
- `build_key` — packs CA cells into key bytes at `mem[640]`

The data sections reveal the initial memory image:

```
(data (i32.const 16)  "...bytecode program...")
(data (i32.const 320) "...encrypted flag...")
```

`run_vm` also reveals the internal helper: one iteration of **Rule 110**
(truth table `01101110` = `0x6E`, toroidal boundaries) computed through a
scratch buffer at `mem[256]`.

### Step 3 — Disassemble maze.bin

```bash
python3 -c "
data = open('maze.bin','rb').read()
i = 0
while i+1 < len(data):
    op, arg = data[i], data[i+1]
    print(f'{i:3d}  0x{op:02X}  0x{arg:02X}')
    i += 2
"
```

The listing shows **why static analysis lies**:

1. **A decoy seed** — 16 `PUSH/STOR` pairs load `1100101101010010` into
   `mem[0..15]`. A parser that stops at "the first complete seed" picks this
   one. It is fully overwritten by...
2. **The real seed** — `1011001001011001`.
3. **Arithmetic mutations** between the seed and the first `CA_STEP`:

   | Bytes | Effect |
   |---|---|
   | `LOAD 0; LOAD 7; XOR; STOR 5` | `mem[5] = 1^0 = 1` |
   | `LOAD 2; LOAD 9; ADD; STOR 3` | `mem[3] = 1+1 = 2` (non-binary!) |
   | `LOAD 0; LOAD 3; XOR; STOR 11` | `mem[11] = 1^2 = 3` (non-binary!) |

   The CA now runs on a cell array that contains values `2` and `3` — the
   `(0x6E >> idx) & 1` formulation still works (indices simply exceed 7 and
   yield 0/1), but any hand-written "binary automaton" simulation is wrong.
4. **Eight `CA_STEP`s**, then `HALT`.
5. **Junk after `HALT`** — extra `CA_STEP`s and fake stores. Counting `0x07`
   bytes across the whole file gives 11 steps instead of 8; grabbing every
   `STOR` yields a poisoned seed.

### Step 4 — Emulate the ISA faithfully

The only reliable route is to implement the VM exactly as the WAT defines it:

```python
PUSH, POP, ADD, XOR, LOAD, STOR, CA_STEP, HALT = range(1, 9)

def rule110_step(mem):
    nxt = bytearray(16)
    for i in range(16):
        l, c, r = mem[(i+15) % 16], mem[i], mem[(i+1) % 16]
        nxt[i] = (0x6E >> ((l << 2) | (c << 1) | r)) & 1
    mem[256:272] = nxt
    mem[0:16] = nxt

def run_vm(prog, mem):
    pc, sp = 0, 512
    while True:
        op, arg = prog[pc], prog[pc+1]; pc += 2
        if   op == PUSH: mem[sp] = arg & 0xFF; sp += 1
        elif op == POP:  sp -= 1
        elif op == ADD:  b, a = mem[sp-1], mem[sp-2]; sp -= 1; mem[sp-1] = (a+b) & 0xFF
        elif op == XOR:  b, a = mem[sp-1], mem[sp-2]; sp -= 1; mem[sp-1] = (a^b) & 0xFF
        elif op == LOAD: mem[sp] = mem[arg]; sp += 1
        elif op == STOR: sp -= 1; mem[arg] = mem[sp]
        elif op == CA_STEP: rule110_step(mem)
        elif op == HALT: break
```

Load `maze.bin` at `mem[16]`, run, and the final cell state is:

```
[1, 1, 0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1]
```

(You can verify this by actually executing `maze.wasm` with wasmtime: call
`run_vm`, then `build_key`, and read `mem[640..657]`.)

### Step 5 — Derive the key

`build_key` packs cells LSB-first with **bitwise OR accumulation** (matters
when cells hold values ≥ 2):

```python
def build_key(mem, length=18):
    key = bytearray(length)
    for i in range(length):
        acc = 0
        for bit in range(8):
            acc |= mem[(i + bit) % 16] << bit
        key[i] = acc & 0xFF
    return key
```

Key (hex): `9b4d26130904020180c0e070b8dc6e379b4d`

### Step 6 — XOR decrypt

```python
enc = open('flag.enc','rb').read()
key = build_key(mem)
flag = "".join(chr(e ^ k) for e, k in zip(enc, key))
print(flag)
```

---
