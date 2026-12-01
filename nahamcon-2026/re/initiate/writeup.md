# Nothing to Steal: Solving `initiate`

*CTF reversing write-up, from the player's seat: I start with only the binary and
the README, and I work every constant out of the disassembly. Box: Ubuntu 24.04.4
LTS on WSL2, x86-64. Tools: binutils, GDB, strace, Python 3. All output is pasted
from my terminal; long listings cut with `...`. GDB ran with `debuginfod` off and
its banner trimmed.*

---

## What I'm given

```console
$ ls
README.md  initiate
$ file initiate
initiate: ELF 64-bit LSB executable, x86-64, ... no PIE, stripped
```

Stripped, so no symbols; no PIE, so the addresses I read in `objdump` are the real
runtime addresses. The README says the password is the flag, that nothing is
stored, and lists these hints: *input is transformed and the result is checked —
recover the transform and invert it; the check code is not what the disassembler
shows on disk; software breakpoints in the checked code are noticed; a debugger
changes the answer.* So I'm not looking for a stored string, I'm looking for a
function to run backwards. Let me build the picture entirely from the binary.

```console
$ ./initiate
initiate> hello
[-] denied
```

## Finding and reading `main`

No symbols, so I get `main` from `_start` (the pointer handed to
`__libc_start_main`):

```console
$ readelf -h initiate | grep Entry
  Entry point address:               0x4013c0
$ objdump -d --start-address=0x4013c0 initiate | grep %rdi
  4013d8:	48 c7 c7 30 11 40 00 	mov    $0x401130,%rdi
```

`main` is `0x401130`. Reading it top to bottom, the part that matters:

```console
$ objdump -d --start-address=0x401130 --stop-address=0x4012be initiate
  ...
  4011ba:	48 83 f9 24          	cmp    $0x24,%rcx            ; len must be 0x24 = 36
  4011be:	0f 85 fa 00 00 00    	jne    4012be
  4011c4:	48 8d 05 25 03 00 00 	lea    0x325(%rip),%rax      # 4014f0
  4011cb:	48 8d 3d 0a 04 00 00 	lea    0x40a(%rip),%rdi      # 4015dc
  4011d2:	48 29 c7             	sub    %rax,%rdi             ; rdi = 0x4015dc-0x4014f0 = 0xec
  4011d5:	e8 d6 02 00 00       	call   4014b0                ; checksum(0x4014f0, 0xec)
  4011df:	48 89 e1             	mov    %rsp,%rcx
  4011f0:	89 c2                	mov    %eax,%edx            ; <- loop: keystream from checksum
  4011f6:	c1 e2 0d             	shl    $0xd,%edx            ;   x ^= x << 13
  4011f9:	31 c2                	xor    %eax,%edx
  4011fd:	c1 e8 11             	shr    $0x11,%eax           ;   x ^= x >> 17
  401200:	31 c2                	xor    %eax,%edx
  401204:	c1 e0 05             	shl    $0x5,%eax            ;   x ^= x << 5
  401207:	31 d0                	xor    %edx,%eax           ;   -> xorshift32
  401213:	48 8d 35 46 2e 00 00 	lea    0x2e46(%rip),%rsi     # 404060
  401220:	...                                                 ; loop: target[i] =
  401223:	0f b6 14 16          	movzbl (%rsi,%rdx,1),%edx   ;   mem[0x404060][i]
  401227:	32 14 01             	xor    (%rcx,%rax,1),%dl    ;   ^ keystream[i]
  401232:	48 83 f8 24          	cmp    $0x24,%rax           ;   for 36 bytes
  401238:	8b 15 6e 2e 00 00    	mov    0x2e6e(%rip),%edx     # 4040ac  (a global)
  401249:	81 f2 b9 79 37 9e    	xor    $0x9e3779b9,%edx     ; K = global ^ 0x9e3779b9
  40124f:	e8 9c 02 00 00       	call   4014f0                ; transform(input, out, K)
  ...                                                          ; then compare out vs target
```

That one screen gives me the whole shape, and several constants:

- The input length must be **36**.
- It checksums a code range `0x4014f0 .. 0x4015dc` (call it `guard`) with a function
  at `0x4014b0`.
- It uses that checksum as the seed of an **xorshift32** keystream (shifts
  13/17/5), and XORs that over a buffer at **`0x404060`** to produce a `target`.
- It builds a key `K = mem[0x4040ac] ^ 0x9e3779b9` and calls a function at
  `0x4014f0` — `transform(input, out, K)`.
- Then it compares `transform(input)` against `target`.

There is no `strcmp` to a flag, and no flag string:

```console
$ strings -n 6 initiate | grep -i flag
$
```

So the flag is only *the input that makes `transform(input) == target`*. Nothing to
dump; I have to invert `transform`. To do that I need four things from the binary:
the checksum algorithm, the target buffer, the transform, and the clean value of
`K`. Let me pull each out.

## The checksum at 0x4014b0

```console
$ objdump -d --start-address=0x4014b0 --stop-address=0x4014e4 initiate
  4014bc:	b8 c5 9d 1c 81       	mov    $0x811c9dc5,%eax      ; h = 0x811c9dc5
  4014c8:	0f b6 0a             	movzbl (%rdx),%ecx
  4014cf:	31 c1                	xor    %eax,%ecx            ; c = h ^ byte
  4014d1:	69 c1 93 01 00 01    	imul   $0x1000193,%ecx,%eax  ; h = c * 0x1000193
  4014d7:	89 c1                	mov    %eax,%ecx
  4014d9:	c1 e9 0d             	shr    $0xd,%ecx           ; h ^= h >> 13
  4014dc:	31 c8                	xor    %ecx,%eax
```

Offset basis `0x811c9dc5`, prime `0x1000193` — that's **FNV-1a**, with an extra
`h ^= h >> 13` fold per byte. I can reproduce it. Note the start pointer is baked in
(`lea 0x34(%rip) # 0x4014f0`), confirming the checksum covers the `guard`/transform
code from `0x4014f0`.

## The transform is encrypted on disk

`transform` is at `0x4014f0`. On disk:

```console
$ objdump -d --start-address=0x4014f0 --stop-address=0x401500 initiate
00000000004014f0 <guard>:
  4014f0:	29 ff                	sub    %edi,%edi
  4014f2:	20 02                	and    %al,(%rdx)
  4014f4:	73 56                	jae    40154c
```

That's nonsense — it's in a section called `guard` and it's encrypted. Something must
decrypt it before `main` runs, which means `.init_array`:

```console
$ objdump -s -j .init_array initiate
 403de8 a0144000 00000000 e0124000 00000000  ..@.......@.....
 403df8 10134000 00000000                    ..@.....
```

Three constructors: `0x4014a0` (compiler boilerplate), `0x4012e0`, `0x401310`.

**`0x4012e0`** is the anti-debug:

```console
$ objdump -d --start-address=0x4012e0 --stop-address=0x40130c initiate
  4012f2:	e8 f9 fd ff ff       	call   4010f0 <ptrace@plt>
  4012f7:	48 83 f8 ff          	cmp    $0xffffffffffffffff,%rax ; ptrace() == -1 ?
  4012fb:	75 0a                	jne    401307
  4012fd:	c7 05 a5 2d 00 00 95 	movl   $0x5bd1e995,0x2da5(%rip)  # 4040ac  ; global = 0x5bd1e995
  401304:	e9 d1 5b
```

So if a tracer is attached, `ptrace(PTRACE_TRACEME)` returns -1 and the global at
`0x4040ac` is set to `0x5bd1e995`. That global is exactly the one `main` XORs into
`K`. So **under a tracer, `K` is wrong.** Clean, that global is 0, so the real key is
`K = 0x9e3779b9`.

**`0x401310`** is the decryptor:

```console
$ objdump -d --start-address=0x401310 --stop-address=0x4013a0 initiate
  40132d:	48 8d 1d bc 01 00 00 	lea    0x1bc(%rip),%rbx      # 4014f0   (guard start)
  401341:	e8 da fd ff ff       	call   401120 <sysconf@plt>  ; page size
  401363:	e8 a8 fd ff ff       	call   401110 <mprotect@plt> ; make guard rwx
  401371:	b8 ef be 37 13       	mov    $0x1337beef,%eax      ; x = 0x1337beef
  401382:	c1 e2 0d             	shl    $0xd,%edx            ; x ^= x << 13
  401385:	31 d0                	xor    %edx,%eax
  401389:	c1 ea 11             	shr    $0x11,%edx          ; x ^= x >> 17
  40138c:	31 c2                	xor    %eax,%edx
  401390:	c1 e0 05             	shl    $0x5,%eax           ; x ^= x << 5
  401393:	31 d0                	xor    %edx,%eax
  401395:	30 03                	xor    %al,(%rbx)          ; guard[i] ^= x & 0xff
```

It `mprotect`s the `guard` page writable and XOR-decrypts it with an xorshift32
keystream seeded by **`0x1337beef`**. So I can decrypt the transform offline — or
just read it from memory after this constructor runs. I'll do the latter, breaking
at `main` (**not** inside `guard` — the README warned about that, and I'll confirm
why below):

```console
$ gdb -q -batch -ex 'break *0x401130' -ex run -ex 'disassemble 0x4014f0,0x401560' \
      -ex kill initiate <<< x
   0x4014f0:	endbr64
   ...
   0x401530:	imul   $0x41c64e6d,%r8d,%r8d   ; s = s*0x41c64e6d
   0x401537:	add    $0x1,%r9d               ; round counter r
   0x401541:	and    $0x7,%ecx               ; rot = r & 7
   0x401544:	add    $0x3039,%r8d            ; s += 0x3039   (LCG seeded by K)
   0x40154e:	shr    $0x10,%eax              ; round key = s >> 16
   ...
```

Now it's real code. Reading the full function: it copies the 36 input bytes into a
state, then runs 16 rounds. Each round derives a key byte from an LCG
(`s = s*0x41c64e6d + 0x3039`, seeded with `K`, byte = `s >> 16` — the glibc
constants again), then does, across the state: add the round key, rotate-left by
`(round & 7)`, and XOR each byte with its neighbour. Every step is invertible.

## Confirming the two booby traps (without the flag)

I don't have the flag yet, so I can't "test the correct password" to see a trap
fire. I don't need to — the `target` is built from `enc_target` and the guard
checksum with **no dependence on my input**, so I can watch it with any 36-byte
string. The length check only needs 36 bytes, so `python3 -c 'print("A"*36)'` gets
me past it. I break right after the target is decrypted (`0x401238`, where `rbp`
points at it) and dump it — once cleanly, once with an extra software breakpoint
inside the guard:

```console
$ D=$(python3 -c 'print("A"*36)')

# clean: break only after the target loop
$ gdb -q -batch -ex 'break *0x401238' -ex "run <<< $D" -ex 'x/16bx $rbp' -ex kill initiate
0x7fffffffdf50:	0x8f	0xc0	0xa6	0xbf	0xc2	0xff	0xcf	0x9f
0x7fffffffdf58:	0x41	0x39	0x1e	0xbe	0x17	0xc9	0x01	0x2f

# with a software breakpoint inside the guard (0x401540), auto-continued
$ gdb -q -batch -ex 'break *0x401540' -ex commands -ex silent -ex continue -ex end \
      -ex 'break *0x401238' -ex "run <<< $D" -ex 'x/16bx $rbp' -ex kill initiate
0x7fffffffdf50:	0x90	0xe3	0x6f	0xe2	0xf6	0x61	0xc5	0xc2
0x7fffffffdf58:	0x49	0x1a	0x29	0x48	0xff	0xe3	0x9a	0xa6
```

Same input, a completely different `target`. The breakpoint's `0xCC` changed the
guard bytes the checksum reads, so the checksum — and the target derived from it — is
corrupted. That's the trap: break inside `transform` to watch it work and you poison
the very value you'd be comparing against. So I break in `main` (not checksummed),
like I did to dump the code, or use hardware breakpoints.

The debugger poison is just as visible, again with any input. The global at
`0x4040ac` is 0 in the file, but read under GDB:

```console
$ gdb -q -batch -ex 'break *0x401238' -ex "run <<< $D" -ex 'x/1wx 0x4040ac' -ex kill initiate
0x4040ac:	0x5bd1e995
```

GDB attached as a tracer, so the `ptrace` constructor set the poison and
`K = 0x5bd1e995 ^ 0x9e3779b9` instead of the clean `0x9e3779b9`. (`strace` shows the
same `ptrace(PTRACE_TRACEME) = -1`.) So whatever I compute, I compute it offline with
the clean key — no debugger attached.

## Inverting it

Now I have everything, all read from the binary:

- length 36;
- decryptor: xorshift32 seeded `0x1337beef` over the `guard` bytes;
- checksum: FNV-1a + `>>13` fold over the decrypted `guard`;
- target: `mem[0x404060] XOR xorshift32(checksum)`;
- transform: 16 rounds of (add LCG key / rotl / xor-neighbour), key `K`;
- clean key `K = 0x9e3779b9`.

My solver reproduces the decrypt + checksum, decrypts the target, and runs the 16
rounds backwards:

```console
$ python3 solve/solve.py initiate
flag{hw_bp_s3lf_ch3ck_1nv3rt_th_arx}

$ python3 solve/solve.py initiate | ./initiate
initiate> [+] access granted
```

That's the first time the flag exists in one piece anywhere — I had to reconstruct
the whole algorithm to produce it. `make test` runs the same end to end.

## Why there was only one path

No stored flag to dump; no compare to patch into revealing one; `ptrace` poison so
naive tracing fails; a self-checksum so you can't breakpoint the transform to peek;
and self-decrypting code so you can't even read the transform statically without
first reversing the decryptor. Every protection pushed me to the same place:
reconstruct `transform` and run it backwards.
