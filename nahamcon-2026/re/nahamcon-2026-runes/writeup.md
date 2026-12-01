# runes — Writeup

## Overview

Players receive only `runes.txt`, a hexadecimal representation of 320 bytes of raw MIPS machine code. It is not an ELF executable, so there is no executable metadata to guide the analysis.

The challenge's trick is that the flag is embedded in a sequence of MIPS instructions. The program constructs encoded 32-bit values, XORs them with a shared key, and stores the decoded values at different memory offsets. The stores are deliberately out of order.

By disassembling the binary, identifying the repeated instruction pattern, and reconstructing the resulting memory, we can recover the flag.

## 1. Convert and disassemble

First, convert the hexadecimal text into a raw binary:

```bash
xxd -r -p downloads/runes.txt runes.bin
```

We now have `runes.bin`, a 320-byte binary containing machine instructions.

Since the supplied file is not an ELF executable, we need to specify the architecture and endianness ourselves.

One option is to import the file into Ghidra as raw bytes, select **MIPS64 little-endian**, and set the image base to zero.

Alternatively, with the appropriate cross-binutils installed, we can disassemble the binary directly:

```bash
mips64el-linux-gnuabi64-objdump \
    -D -b binary -m mips:isa64r2 -EL runes.bin
```

Here, `-b binary` tells `objdump` to treat the input as a raw binary, while `-EL` specifies little-endian instruction encoding.

The instructions are fixed-width, 32-bit MIPS instructions. The important part is recognizing the initial setup and the repeating sequence used to decode the embedded data.

## 2. Identify the destination and XOR key

The program begins with the following instructions:

```asm
lui     $t4, 0x40
lui     $t7, 0xa5c3
ori     $t7, $t7, 0xd21f
```

The first instruction initializes the destination base address:

```text
$t4 = 0x00400000
```

The next two instructions construct the shared XOR key:

```text
$t7 = 0xA5C3D21F
```

Under MIPS64 semantics, `lui` sign-extends its 32-bit result to 64 bits. Consequently, the complete 64-bit key register value is:

```text
$t7 = 0xFFFFFFFFA5C3D21F
```

The key observation is that the subsequent instructions repeatedly construct another value, XOR it with this key, and store the result.

**Note on register names:** Register aliases depend on the ABI naming convention. For example, register 12 is called `$t4` under O32 conventions but `$t0` under N32/N64 conventions. Likewise, register 15 is `$t7` under O32 and `$t3` under N32/N64. These names refer to the same physical registers, so the difference does not affect the analysis.

## 3. Recognize the decoding pattern

Each data block follows the same instruction pattern:

```asm
lui     $t5, HIGH
ori     $t5, $t5, LOW
xor     $t5, $t5, $t7
sw      $t5, OFFSET($t4)
```

The instructions perform four operations:

1. `lui` loads the upper 16 bits of an encoded value.
2. `ori` supplies its lower 16 bits.
3. `xor` decodes the value using the shared key.
4. `sw` stores the decoded 32-bit word at the specified offset from the destination address.

For example, consider this block:

```asm
lui     $t5, 0x92f0
ori     $t5, $t5, 0xb164
xor     $t5, $t5, $t7
sw      $t5, 4($t4)
```

The first two instructions construct the encoded word:

```text
Encoded word = 0x92F0B164
```

The XOR operation decodes it:

```text
0x92F0B164 XOR 0xA5C3D21F = 0x3733637B
```

On MIPS64, both operands have identical upper 32 bits set, so those bits cancel during the XOR. The result is `0x000000003733637B`.

The `sw` instruction writes the lower 32 bits to the destination address plus `0x04`.

Because the target is little-endian, the bytes appear in memory in least-significant-byte-first order:

```text
Decoded word:  0x3733637B
Memory bytes:  7B 63 33 37
ASCII:         {c37
```

Repeating this process for each block reveals the flag's individual pieces.

## 4. Decode the values and reconstruct memory

The destination offsets are not encountered in ascending order during execution. To reconstruct the output, we must associate every decoded word with its destination offset and then arrange the results by address.

The following table is sorted by **destination offset**, rather than instruction execution order.

| Store offset | Encoded word | Decoded word | Bytes written |
|---:|---:|---:|---|
| `0x00` | `0xC2A2BE79` | `0x67616C66` | `flag` |
| `0x04` | `0x92F0B164` | `0x3733637B` | `{c37` |
| `0x08` | `0xC1F0E52C` | `0x64333733` | `373d` |
| `0x0C` | `0xC4F2B62A` | `0x61316435` | `5d1a` |
| `0x10` | `0x90A0EB2F` | `0x35633930` | `09c5` |
| `0x14` | `0xC6A2B17D` | `0x63616362` | `bcac` |
| `0x18` | `0x9DF2EB7C` | `0x38313963` | `c918` |
| `0x1C` | `0xC4F5B37A` | `0x61366165` | `ea6a` |
| `0x20` | `0x95A6E62F` | `0x30653430` | `04e0` |
| `0x24` | `0xC6F3E32F` | `0x63303130` | `010c` |
| `0x28` | `0x90F3E47C` | `0x35303663` | `c605` |
| `0x2C` | `0x92A5E22E` | `0x37663031` | `10f7` |
| `0x30` | `0x96F5EB79` | `0x33363966` | `f963` |
| `0x34` | `0xC0F7E52E` | `0x65343731` | `174e` |
| `0x38` | `0x90A6B72C` | `0x35656533` | `3ee5` |
| `0x3C` | `0x96A5E27A` | `0x33663065` | `e0f3` |
| `0x40` | `0x92A0EA28` | `0x37633837` | `78c7` |
| `0x44` | `0xA5C3AF2C` | `0x00007D33` | `3}` followed by two NUL bytes |

Concatenating the bytes in ascending offset order reconstructs the original string.

The last decoded word is `0x00007D33`. Its little-endian representation is:

```text
33 7D 00 00
```

The first two bytes are ASCII `3}`. The remaining two bytes are NUL padding, so the flag ends at the closing brace.

