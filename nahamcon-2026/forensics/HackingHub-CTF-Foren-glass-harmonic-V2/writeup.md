# Glass Harmonic — manual

- `recital.mp4` — the phone in the third row, about 7 seconds
- `soundboard.wav` — the engineer's mix, longer than the picture
- `program.txt` — the rate is the mask, and the score says how much of it to keep

The phone audio is a low-passed room tone. The QR, the phase message, and the rhythm are on the board mix. The score and the SEI are in the MP4.

Tools: Audacity (or any spectrogram and phase invert), `zbarimg`, a Morse chart, an H.264 NAL walk, the Bacon 24 table, `marshal`.

## 1. Null the mid

`soundboard.wav` is 44100 Hz stereo. The music, the clicks, and the spectrogram are identical in both channels. A second Morse carrier was mixed in opposite polarity.

```text
side = (L − R) / 2
mid  = (L + R) / 2
```

In Audacity: invert one channel, mix to mono, amplify. The side channel is Morse at **700 Hz**. Unit 80 ms, dash and letter gap 3, word gap 7.

```text
QR IS ALPHABET NOT PLAINTEXT BACON 24 MERGES IJ AND UV
```

So the picture in the spectrogram is an alphabet, not the plaintext, and it is the 24-letter Bacon cipher (I with J, U with V).

## 2. The spectrogram

On the mid, from the start of the file, a QR is painted between **6200 Hz** and **7800 Hz**. One column every **50 ms**. The top row is 7800 Hz. A steady marker at **6000 Hz** is present in every column, including the white ones, so the quiet zone does not drop the clock.

Screenshot that band, or rebuild the bitmap and scan it.

```bash
zbarimg --raw /tmp/qr.png
```

```text
BACON24
```

That confirms the phase channel. It is not the flag.

## 3. The rhythm, then the SEI

After the QR, the mid channel has a second Morse carrier at **1800 Hz**. Same element timing.

```text
READ THE SEI
```

The video is H.264 in an MP4 (`avcC` length-prefixed NALs, 4-byte lengths). User-data SEI is NAL type 6, payload type 5. The 16-byte UUID is `CTF-GLASS-HARM!!` and the ASCII after it is the message. Undo emulation-prevention bytes before reading the payload size.

Seven IDR pictures carry, in decode order:

```text
BAR 2
BAR 4
BAR 5
BAR 6
BAR 8
BAR 9
BAR 10
```

`ffmpeg -v debug` / a bitstream trace will show NAL type 6. The automated walk is `video_samples()` plus `sei_messages()` in `challenge/ctf/mp4edit.py`. Order is the order of the IDRs, which is the order of the letters.

## 4. The score in the slack

The MP4 ends with a `free` atom whose payload starts `SHEET\x00` and then a PNG. `binwalk` or a search for `\x89PNG\r\n\x1a\n` finds it. Open it with anything that stops at `IEND`. Do not stop reading the file there.

The sheet is numbered. The legend says the lower notehead is **A** and the upper notehead is **B**, five notes to a bar, left to right. Bars 1, 3, and 7 are decoys. The SEI order picks bars 2, 4, 5, 6, 8, 9, 10.

Classic Bacon 24. Five symbols, `A` = 0 and `B` = 1, I/J share a cell, U/V share a cell:

| | | | |
| --- | --- | --- | --- |
| A `AAAAA` | B `AAAAB` | C `AAABA` | D `AAABB` |
| E `AABAA` | F `AABAB` | G `AABBA` | H `AABBB` |
| I/J `ABAAA` | K `ABAAB` | L `ABABA` | M `ABABB` |
| N `ABBAA` | O `ABBAB` | P `ABBBA` | Q `ABBBB` |
| R `BAAAA` | S `BAAAB` | T `BAABA` | U/V `BAABB` |
| W `BABAA` | X `BABAB` | Y `BABBA` | Z `BABBB` |

Those seven bars spell:

```text
LOWBYTE
```

The program note said the recorder's rate is the mask and the score says how much of it to keep. The WAV header rate is 44100. The low 8 bits are `44100 & 0xFF = 68` (`0x44`).

## 5. Past IEND

The PNG is a polyglot. Immediately after the `IEND` chunk (type, then the 4-byte CRC) is a Python `marshal` code object, not a `.pyc` header. On the same Python that built the case (3.12 here):

```python
import marshal
code = marshal.loads(open("recital.mp4", "rb").read()[iend_plus_8:])
secret = next(item for item in code.co_consts if isinstance(item, bytes))
print(bytes(byte ^ 68 for byte in secret))
```

`co_consts` holds the ciphertext, not the flag. XOR with `68`.