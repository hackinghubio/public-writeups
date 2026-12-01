# Challenge Writeup

## **Analysis of Given Assets**

* **Binary analysis**:
```sh
$ file chall
chall: ELF 64-bit LSB pie executable, x86-64, version 1 (GNU/Linux), static-pie linked, not stripped

$ checksec --file=chall
    Arch:       amd64-64-little
    RELRO:      Full RELRO
    Stack:      Canary found
    NX:         NX enabled
    PIE:        PIE enabled
    SHSTK:      Enabled
    IBT:        Enabled
    Stripped:   No
```

The binary is statically linked, so the download only needs `chall`. NX is enabled for the normal process mappings; the challenge deliberately creates a separate RWX mapping for the submitted shellcode.

### Summary
The important constraint is the byte sort. The decoded shellcode is divided into 8-byte blocks, and each block is sorted independently in ascending order before execution. Bytes can be arranged freely inside a block in the submitted base64 data, but the resulting block must already be sorted if the instruction stream is to remain intact.

## **Static Analysis: Reverse-Engineering the Binary**

The program:
1. Reads a line of base64 input and decodes at most 0x60 bytes.
2. Bubble-sorts the bytes in every 8-byte block.
3. Maps an RWX page with `mmap()` and copies the transformed bytes there.
4. Stores `/bin/sh` at offset 0x100 in that page.
5. Calls the mapping as a function with `(mapping, mapping + 0x100)` as arguments.

Under the x86-64 System V calling convention, the second argument arrives in `RSI`. The shellcode can use that low address as the pathname for `execve`.

## **Dynamic Analysis: Testing the Waters**

The service asks for base64 shellcode. After decoding, the bytes are visibly sorted in groups of eight. Since the mapping is executable, the goal is to build a short shellcode sequence that keeps every group sorted and then starts `/bin/sh`.

## **Exploitation Strategy**

The payload uses the legacy `int 0x80` interface from 64-bit mode. For its `execve` syscall, Linux expects:

| Register | Value |
| --- | --- |
| `EAX` | `11` (`execve`) |
| `EBX` | pathname pointer |
| `ECX` | `argv` pointer, set to `NULL` |
| `EDX` | `envp` pointer, set to `NULL` |

The shellcode sets these values as follows:

1. `push 0x7f; pop rax; sub al, 0x74` leaves `EAX = 0x0b`.
2. `mov ebx, esi` copies the supplied `/bin/sh` pointer into the legacy syscall's pathname register.
3. `xor ecx, ecx` and `xor edx, edx` clear the `argv` and `envp` pointers.
4. `int 0x80` replaces the process with `/bin/sh`.

The shellcode uses harmless pushes, NOPs, and `clc` instructions to fill the rest of each sorted block. The `int 0x80` instruction is split over a block boundary: byte `0xcd` is the last byte of one block, while byte `0x80` is the first byte of the next. Each individual block therefore remains ascending.

The challenge uses `MAP_32BIT` for its RWX mapping. That keeps both the shellcode mapping and its `/bin/sh` string below 2 GB, so the legacy syscall interface can address the pathname.

### Summary
1. Build a 72-byte shellcode payload whose 8-byte blocks are already sorted.
2. Set the legacy `execve` registers, taking the pathname pointer from `RSI`.
3. Execute `int 0x80` and use the resulting shell to read `flag.txt`.

## **Solve Script**

The full solve script is [here](./challenge/solution/exploit.py).

## **Proof of Concept**

```sh
$ ./exploit.py
flag{a78e942a6d2a8a7e20ae44458e700b4486fe182bba2caf42debf85ed90c9d2d0}

$ ./exploit.py REMOTE
flag{a78e942a6d2a8a7e20ae44458e700b4486fe182bba2caf42debf85ed90c9d2d0}
```

## **Final Notes (From Author)**

This challenge is a small introduction to shellcode under a byte-level constraint. The trick is to treat the 8-byte sorting boundaries as part of the instruction encoding: the `int 0x80` opcode and its immediate are placed on opposite sides of a boundary, while the surrounding bytes serve as safe padding.
