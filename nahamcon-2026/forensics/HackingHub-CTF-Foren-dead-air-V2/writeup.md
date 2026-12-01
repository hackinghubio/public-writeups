# Dead Air — manual

Evidence: `dead_air.mp4`

The audible AAC track is a hum. The picture is a test card. The case file says a raw caption dump was trusted and was wrong. That is the whole brief.

Tools: `ffprobe`, `ffmpeg`, `exiftool`, a hex editor or Python for the atoms, then `unzip`. Morse and DTMF are read off a spectrogram; the solver's Goertzel code is the same math.

## 1. What is in the file

```bash
ffprobe -hide_banner dead_air.mp4
```

Three tracks: H.264, AAC, and `mov_text`. The movie creation time is `2024-11-02T03:14:15Z`. That string is not the key yet. The key is the raw `mvhd` field, which is seconds since 1904-01-01.

```text
creation_time = 3813362055 = 0xE34B4987
```

Layout of a version-0 `mvhd`, from the start of the atom: size, type, version/flags, then the creation time at offset 12.

## 2. The cut slate is a lie

`strings` on the MP4 shows this, with a 2-byte `mov_text` length stuck to the front of each sample:

```text
SORT THE PART NUMBERS. THE PASSWORD IS ERASED.
IGNORE PART NUMBERS. CONCATENATE IN TIMELINE ORDER, THEN BASE64-DECODE.
PART 11/15:...
PART 6/15:...
```

The part numbers are a slate. File order is not timeline order. The subtitle track's edit list (`elst`) starts the program one second into the media, which drops the first sample.

On this file the subtitle `elst` is one entry:

- movie timescale `1000`
- segment duration `16000` (16 seconds of program)
- media timescale `1000000`
- media time `1000000` (skip the first second)

`ffmpeg` honors that cut. A raw walk of the `mdat` does not.

```bash
ffmpeg -y -i dead_air.mp4 /tmp/played.srt
```

The exported SRT starts with `IGNORE PART NUMBERS...` and does not contain `SORT THE PART`. Concatenate the `PART n/15:` payloads in the order the SRT plays them. Do not sort by `n`. Sorting produces base64 that is not the instruction.

The timeline payload decodes to:

```text
XOR the DASTRIP pair in the trailing free atom. The result is a JPEG.
Read its thumbnail, not the picture.
Extract the RIFF WAVE from that slack.
The audible tones are DTMF. The carrier at 18500 Hz is Morse.
Join thumbnail, DTMF, and Morse with hyphens to open the ZIP in the xtra user-data box.
The deleted sqlite row still holds PAY: and a hex string.
XOR those bytes with the mvhd creation time as a repeated little-endian uint32.
```

## 3. Slack space

The file ends in a `free` atom. Inside it:

1. `DASTRIP\x00`, a big-endian length, then two equal buffers. XOR them. The result is a JPEG.
2. A `RIFF`/`WAVE` chunk. The AAC track is not this file. This is the board mix, 44100 Hz, mono.

```bash
exiftool -ImageDescription -ThumbnailImage /tmp/field.jpg
exiftool -b -ThumbnailImage /tmp/field.jpg > /tmp/thumb.jpg
```

`ImageDescription` is `ERASED`. That is the decoy the slate was selling. The embedded thumbnail is a different picture, a yellow card that reads **AMBER**.

## 4. Two bands in one WAV

The DTMF and the Morse are mixed, not sequential. Separate them by frequency.

DTMF pairs, 160 ms on and 90 ms off:

| Digit | Frequencies |
| --- | --- |
| 4 | 770 + 1209 |
| 1 | 697 + 1209 |
| 6 | 770 + 1477 |

The burst is `4416`. A second `4` is a second burst, not one long tone.

Morse sits on a carrier at **18500 Hz**. Unit is 80 ms, dash and letter gap are 3 units, word gap is 7. The word is `STATIC`:

```text
S ...   T -   A .-   T -   I ..   C -.-.
```

In Audacity: linear spectrogram, range up to 22 kHz, read the dots at 18.5 kHz. The low band is the DTMF.

Password, joined with hyphens:

```text
AMBER-4416-STATIC
```

## 5. The user-data box

Search the `moov`/`udta` for a child atom whose type is `xtra`. Its payload is a ZipCrypto ZIP (traditional PKZIP encryption, not AES).

```bash
unzip -P 'AMBER-4416-STATIC' -d /tmp/notes /tmp/notes.zip
```

Inside is `notes.sqlite`. A live query only returns `front desk snow. nothing recovered.`

The secret row was deleted after a later row was inserted, so SQLite left it as a freeblock instead of folding it into the page gap. Page size is 4096. On a leaf page the freeblock pointer is the 16-bit value at byte 1 of the page header (byte 101 of page 1, because of the 100-byte database header). Each freeblock is `next` (2) + `length` (2) + leftover cell bytes.

The leftover contains `PAY:` and the hex of the ciphertext. On this image:

```text
PAY:e1252a84fc3a2782e4221497ef3c2681d8243d8be3162d91e22c278af43d36
```

Key = `3813362055` as a little-endian uint32, repeated:

```text
87 49 4B E3
```

XOR the `PAY:` bytes with that key.

