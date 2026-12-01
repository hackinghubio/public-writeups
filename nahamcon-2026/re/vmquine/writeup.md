# Three Locked Rooms: Solving `vmquine`

*CTF reversing write-up, from the player's seat: only the binary and the README to
start, every constant worked out of the disassembly. Box: Ubuntu 24.04.4 LTS on
WSL2, x86-64. Tools: binutils, GDB, strings, Python 3. All output is pasted from my
terminal; long listings cut with `...`. GDB ran with `debuginfod` off and its banner
trimmed.*

---

## What I'm given

```console
$ ls
README.md  vmquine
$ file vmquine
vmquine: ELF 64-bit LSB executable, x86-64, ... no PIE, stripped
```

The README: a small machine runs three programs over three parts of the input, the
input is the flag, nothing is stored. Hints: *the executed opcodes aren't the ones
your disassembler labels — it builds its own map at startup; the interpreter code
isn't readable on disk; two of the three programs unlock in order from the previous
answer plus the interpreter being intact; software breakpoints in the interpreter
are noticed and a debugger changes the keys.* So: a custom VM, self-modifying
interpreter, a staged chain, and anti-debug — and no stored flag, so I model the VM
and run each program backwards.

```console
$ printf 'flag{AAAAAAA_BBBBB_CCCCCCCC}\n' | ./vmquine
vmquine> [-] denied
$ strings -n 6 vmquine | grep -i flag
$
```

No flag string, confirmed.

## Reading `main`

```console
$ readelf -h vmquine | grep Entry
  Entry point address:               0x4015d0
$ objdump -d --start-address=0x4015d0 vmquine | grep %rdi
  4015e8:	48 c7 c7 50 11 40 00 	mov    $0x401150,%rdi
```

`main` is `0x401150`. Walking it, the structure and the constants fall out:

```console
$ objdump -d --start-address=0x401150 --stop-address=0x4014b0 vmquine
  ...
  4011b2:	b9 34 12 cd ab       	mov    $0xabcd1234,%ecx     ; seed 0xabcd1234
  4011c0:	69 c9 6d 4e c6 41    	imul   $0x41c64e6d,%ecx,%ecx ; LCG...
  4011cc:	81 c1 39 30 00 00    	add    $0x3039,%ecx         ; ...+0x3039
  4011d7:	f7 f7                	div    %edi                 ; -> Fisher-Yates shuffle
  ...
  4012a2:	48 83 f9 1c          	cmp    $0x1c,%rcx           ; total len = 0x1c = 28
  4012b1:	48 8d 35 96 0d 00 00 	lea    0xd96(%rip),%rsi      # 40204e  "flag{"
  4012bb:	e8 20 fe ff ff       	call   4010e0 <memcmp@plt>  ; prefix check
  4012f9:	48 8d 35 d0 04 00 00 	lea    0x4d0(%rip),%rsi      # 4017d0   (guard start)
  401302:	bb c5 9d 1c 81       	mov    $0x811c9dc5,%ebx     ; h = 0x811c9dc5
  401307:	48 8d 0d 47 06 00 00 	lea    0x647(%rip),%rcx      # 401955   (guard end)
  40134e:	31 d8                	xor    %ebx,%eax           ; FNV over guard...
  401350:	69 c0 93 01 00 01    	imul   $0x1000193,%eax,%eax ; ...prime 0x1000193
  401379:	48 8d 3d b0 0c 00 00 	lea    0xcb0(%rip),%rdi      # 402030   prog1
  401383:	e8 48 04 00 00       	call   4017d0                ; vm_run(prog1, s1)   STAGE 1
  40138d:	48 8d 35 90 0c 00 00 	lea    0x90c(%rip),%rsi      # 402024   exp1
  401397:	e8 44 fd ff ff       	call   4010e0 <memcmp@plt>  ; out == exp1 ?
  4013b1:	e8 0a 03 00 00       	call   4016c0                ; mixhash(s1)         STAGE 2
  4013be:	8b 15 fc 2c 00 00    	mov    0x2cfc(%rip),%edx     # 4040c0   (dbg global)
  4013c8:	48 8d 3d b1 2c 00 00 	lea    0x2cb1(%rip),%rdi     # 404080   enc2
  4013d7:	31 da                	xor    %ebx,%edx           ; key2 = mixhash ^ cks ...
  4013d9:	31 c2                	xor    %eax,%edx           ; ... ^ dbg
  4013e6:	e8 25 03 00 00       	call   401710                ; decode(enc2, key2)
  401418:	e8 b3 03 00 00       	call   4017d0                ; vm_run(prog2, s2)
  401428:	e8 b3 fc ff ff       	call   4010e0 <memcmp@plt>
  401447:	e8 74 02 00 00       	call   4016c0                ; mixhash(s2)         STAGE 3
  40144c:	8b 15 6e 2c 00 00    	mov    0x2c6e(%rip),%edx     # 4040c0   (dbg global)
  40145a:	48 8d 3d ff 2b 00 00 	lea    0x2bff(%rip),%rdi     # 404060   enc3
  401461:	31 da                	xor    %ebx,%edx           ; key3 = mixhash ^ cks ^ dbg
  401463:	31 c2                	xor    %eax,%edx
  401479:	e8 92 02 00 00       	call   401710                ; decode(enc3, key3)
  40149f:	e8 2c 03 00 00       	call   4017d0                ; vm_run(prog3, s3)
```

That lays out the whole machine:

- A **Fisher-Yates shuffle** seeded with **`0xabcd1234`** (glibc LCG) builds something
  at startup — the opcode map the README mentioned.
- Input length is **28**, prefix `flag{`.
- It **FNV-checksums** a code range `0x4017d0 .. 0x401955` (the interpreter) with offset
  `0x811c9dc5` / prime `0x1000193`.
- **Stage 1:** `vm_run(prog1@0x402030, s1)`, result compared to `exp1@0x402024`.
- **Stage 2:** `key2 = mixhash(s1) ^ checksum ^ mem[0x4040c0]`; `decode(enc2@0x404080,
  key2)`; `vm_run`; compare.
- **Stage 3:** same with `s2`, `enc3@0x404060`.

So each stage key folds three things: the previous segment's `mixhash`, the
interpreter checksum, and a global at `0x4040c0`. I need the VM, `mixhash`, the
decoder, the checksum, and that global. Let me collect them.

## The pieces

**mixhash at 0x4016c0:**

```console
$ objdump -d --start-address=0x4016c0 --stop-address=0x4016f0 vmquine
  4016c6:	bf 00 10 00 00       	mov    $0x1000,%edi         ; 0x1000 = 4096 rounds
  4016cb:	b8 c5 9d 1c 81       	mov    $0x811c9dc5,%eax     ; FNV offset
  4016e9:	69 d2 93 01 00 01    	imul   $0x1000193,%edx,%edx ; FNV prime
```

FNV again, but wrapped in a 4096-round outer loop — a deliberately long hash. Not
something to reverse; something to *run* on a known segment.

**The decoder at 0x401710** is a xorshift32 keystream XORed over the blob (shifts
13/17/5), and the decoded layout is `[prog_len][prog...][exp_len][exp...]`.

**The global at 0x4040c0** is set by a constructor. The constructors are in
`.init_array`:

```console
$ objdump -s -j .init_array vmquine
 403de8 b0164000 00000000 f0144000 00000000  ..@.......@.....
 403df8 20154000 00000000                     .@.....
```

`0x4014f0` and `0x401520` (plus boilerplate `0x4016b0`). `0x4014f0` is the anti-debug:

```console
$ objdump -d --start-address=0x4014f0 --stop-address=0x401520 vmquine
  401502:	e8 09 fc ff ff       	call   401110 <ptrace@plt>
  401507:	48 83 f8 ff          	cmp    $0xffffffffffffffff,%rax
  40150d:	c7 05 a9 2b 00 00 a5 	movl   $0xa5a5a5a5,0x2ba9(%rip)  # 4040c0  ; dbg = 0xa5a5a5a5
```

So under a tracer the global at `0x4040c0` becomes `0xa5a5a5a5`, poisoning every stage
key. Clean, it's 0.

## The interpreter is encrypted; decrypt it

`vm_run` is at `0x4017d0`. On disk it's nonsense (it's in a `guard` section). The
other constructor, `0x401520`, decrypts it:

```console
$ objdump -d --start-address=0x401520 --stop-address=0x4015b0 vmquine
  401573:	e8 b8 fb ff ff       	call   401130 <mprotect@plt> ; guard -> rwx
  401581:	b8 11 ee ff c0       	mov    $0xc0ffee11,%eax      ; x = 0xc0ffee11
  401592:	c1 e2 0d             	shl    $0xd,%edx            ; xorshift32 (13/17/5)
  401599:	c1 ea 11             	shr    $0x11,%edx
  4015a0:	c1 e0 05             	shl    $0x5,%eax
  4015a5:	30 03                	xor    %al,(%rbx)          ; guard[i] ^= x & 0xff
```

Decryptor keystream seeded `0xc0ffee11`. I read the decrypted interpreter from memory
by breaking at `main` (never inside `guard` — that's the booby trap):

```console
$ gdb -q -batch -ex 'break *0x401150' -ex run -ex 'x/6i 0x4017d0' -ex kill vmquine <<< x
Breakpoint 1, 0x0000000000401150 in ?? ()
   0x4017d0:	endbr64
   0x4017d4:	test   %ecx,%ecx
   0x4017d6:	jle    0x401954
   0x4017dc:	push   %r15
   ...
```

Reading it, it's a per-byte stack machine with seven opcodes dispatched through the
shuffled map: push the input byte, add/xor/rotate-left/subtract an immediate, output,
halt. I replay the `0xabcd1234` shuffle to recover which disk byte means which
opcode, then stage 1's plaintext program (`prog1@0x402030`) disassembles and I invert
it per byte.

## Confirming the booby traps (without the flag)

No flag yet, so I confirm the traps on values that don't depend on it. The
interpreter checksum is computed from the `guard` bytes alone, before stage 1 runs,
so any 28-byte `flag{..._.._...}`-shaped dummy reaches it. I read the checksum
(`ebx` at `0x401379`, just after the FNV loop) once cleanly and once with a software
breakpoint inside the interpreter:

```console
$ D='flag{AAAAAAA_BBBBB_CCCCCCCC}'

# clean
$ gdb -q -batch -ex 'break *0x401379' -ex "run <<< $D" -ex 'p/x $ebx' -ex kill vmquine
$1 = 0xba7f847f

# with a software breakpoint inside the interpreter (0x401830)
$ gdb -q -batch -ex 'break *0x401830' -ex commands -ex silent -ex continue -ex end \
      -ex 'break *0x401379' -ex "run <<< $D" -ex 'p/x $ebx' -ex kill vmquine
$1 = 0x4249d8db
```

The checksum changes from `0xba7f847f` to `0x4249d8db` just because a breakpoint sits
in the interpreter — and that checksum is XORed into every stage key, so any stage I
tried to decrypt while breakpointed there would get a wrong key and decode to
garbage. That's the trap: don't breakpoint inside `guard`; break in `main` (where I
dumped the decrypted code) or use hardware breakpoints.

The debugger poison, again flag-independent — the global at `0x4040c0` is 0 in the
file but reads poisoned under GDB:

```console
$ gdb -q -batch -ex 'break *0x401379' -ex "run <<< $D" -ex 'x/1wx 0x4040c0' -ex kill vmquine
0x4040c0:	0xa5a5a5a5
```

So every stage key under a debugger is off by `0xa5a5a5a5`. I solve offline with the
clean (zero) global.

## Solving the chain

Everything above — the shuffle (`0xabcd1234`), the decryptor (`0xc0ffee11`), the FNV
checksum over `0x4017d0..0x401955`, `mixhash` (4096 FNV rounds), the xorshift decoder,
and `key = mixhash(prev) ^ checksum ^ dbg` with `dbg=0` clean — is read straight from
the binary. My solver reproduces it and inverts stage by stage:

```console
$ python3 solve/trace.py
[SMC] decrypted interpreter checksum FNV = 0xba7f847f
[T1] opcode map (disk byte -> op): {0x15:OUT, 0x67:HALT, 0x76:ADDI, 0x8d:XORI, 0x9d:ROLI, 0xd0:SUBI, 0xd8:PUSHB}
[stage1] prog1: PUSHB ; XORI 0x5a ; ADDI 0x11 ; ROLI 0x03 ; OUT ; HALT | exp1: e9e3c9f902fb3a
[stage1] -> S1 = v1rtu4l
[stage2] key = mixhash(S1) ^ cks = 0x4d88dd3d
[stage2] prog2: PUSHB ; ADDI 0x2c ; XORI 0x7e ; ROLI 0x05 ; SUBI 0x03 ; OUT ; HALT | exp2: 39d8c03b3a
[stage2] -> S2 = st4ck
[stage3] key = mixhash(S2) ^ cks = 0x023b14b1
[stage3] prog3: PUSHB ; ROLI 0x01 ; XORI 0x33 ; SUBI 0x19 ; ADDI 0x40 ; OUT ; HALT | exp3: 10821c0a78167c22
[stage3] -> S3 = m4ch1n3d

flag{xxx}
```

Each decoded stage disassembles cleanly and ends in `OUT ; HALT`; a wrong previous
segment would produce random bytes that aren't valid opcodes, so a clean decode
confirms the chain is on track. Feeding it back:


## Why there was only one path

No stored flag; no patch that reveals one; `ptrace` poison; a self-checksum that
makes breakpoints in the interpreter fatal; a self-decrypting interpreter you can't
read statically without the decryptor; and a three-stage chain where each key needs
both the previous *answer* and the intact *interpreter bytes*. All of it funnels to
one route: decrypt and model the VM, then invert stage 1 → derive key 2 → invert
stage 2 → derive key 3 → invert stage 3.
