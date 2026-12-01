# Signal Bleed Writeup

### 1. Recon - enumerate the container, not the video

```bash
file sortie_0417.mp4
ffprobe -v error -show_entries stream=index,codec_type,codec_name -of csv sortie_0417.mp4
ffprobe -v error -show_chapters sortie_0417.mp4
ffprobe -v error -show_entries format_tags -of default=noprint_wrappers=1 sortie_0417.mp4
```

Output (abridged):

```text
stream,0,h264,video
stream,1,aac,audio
stream,2,flac,audio
stream,3,mov_text,subtitle
stream,4,bin_data,data
```

Three things matter: a **second audio stream** (`flac` - lossless,
unlike the main AAC track, which is the classic hint that bit-exact
sample LSBs are in play), an **embedded subtitle track**, and the
format-level `comment` tag, which is a **decoy flag**
(`flag{k7_c4m_l1nk_d3c0y}`) placed to catch flag-regex/grep behavior.

### 2. Required stamp A - subtitle "seal ref"

```bash
ffmpeg -y -i sortie_0417.mp4 -map 0:s:0 -c:s srt subs_out.srt
cat subs_out.srt
```

```text
1
00:00:01,000 --> 00:00:04,000
factory seal ref: f988a2519ae9da9a
```

`ref = f988a2519ae9da9a`

### 3. Required stamp B - FLAC stream LSB marker

```bash
ffmpeg -y -i sortie_0417.mp4 -map 0:2 -c:a pcm_s16le stream2.wav
```

```python
import scipy.io.wavfile as wavfile

sr, data = wavfile.read("stream2.wav")
if data.ndim > 1:
    data = data[:, 0]

len_bits = [(int(data[i]) & 1) for i in range(8)]
byte_len = 0
for b in len_bits:
    byte_len = (byte_len << 1) | b

total_bits = 8 + byte_len * 8
all_bits = [(int(data[i]) & 1) for i in range(total_bits)]
out = bytearray()
for i in range(0, len(all_bits), 8):
    byte = 0
    for b in all_bits[i:i+8]:
        byte = (byte << 1) | b
    out.append(byte)

print(bytes(out[1:1+byte_len]))
```

```text
b'ede810200e'
```

The payload is: 1 length byte (big-endian count of payload bytes),
then the payload, one bit per PCM sample LSB, MSB-first per byte. This
only works because the stream is lossless; the same attempt on the
main AAC track produces only codec noise by design.

`marker = ede810200e`

### 4. The file is also an archive

```bash
unzip -l sortie_0417.mp4
unzip sortie_0417.mp4 mission_key.sealed seal_selftest.log
```

```text
       37  ...  mission_key.sealed
      300  ...  seal_selftest.log
```

`seal_selftest.log` is the key to the last step:

```text
KESTREL-7 ISR RECORDER - PAYLOAD SEAL MODULE (DUAL-FOLD) v2.3
FACTORY SELF-TEST VECTOR - NOT FOR FLIGHT USE
ref    = TGT-3448
marker = 649055
plain  = K7 ISR SEAL SELF-TEST VECTOR - STAMP VERIFY OK
sealed = 7791be8515ae056421cf3583521541f70e8d60e8cc0eb3768f112392b382aed068e7d39c66aa60652dc820834e1b
```

The vector's two stamps are the **decoy channels**: `ref = TGT-3448`
is the QR code flashed for only 3 of 225 frames, and
`marker = 649055` is the audible DTMF sequence in the main track. So
even the derivation hint requires decoding two decoys.

### 5. Derive the seal construction from the self-test vector

The algorithm is nowhere documented. With a known plaintext/ciphertext
pair and its two stamps, candidate constructions can be tested offline:

```python
import hashlib, hmac, re, zipfile, io

z = zipfile.ZipFile("sortie_0417.mp4")
log = z.read("seal_selftest.log").decode()
f = dict(re.findall(r"^(ref|marker|plain|sealed)\s*=\s*(.+)$", log, re.M))
ref, marker = f["ref"], f["marker"]
plain, sealed = f["plain"].encode(), bytes.fromhex(f["sealed"])

def xor(a, b): return bytes(x ^ y for x, y in zip(a, b))
def rep(key, n): return bytes(key[i % len(key)] for i in range(n))

cands = {
    "HMAC(key=marker,msg=ref)": hmac.new(marker.encode(), ref.encode(), hashlib.sha256).digest(),
    "HMAC(key=ref,msg=marker)": hmac.new(ref.encode(), marker.encode(), hashlib.sha256).digest(),
    "sha256(ref+marker)": hashlib.sha256((ref + marker).encode()).digest(),
    "sha256(marker+ref)": hashlib.sha256((marker + ref).encode()).digest(),
}
cands["xor(both HMAC orientations)"] = xor(cands["HMAC(key=marker,msg=ref)"],
                                           cands["HMAC(key=ref,msg=marker)"])

for name, key in cands.items():
    if rep(key, len(plain)) == xor(plain, sealed):
        print("MATCH:", name)
```

```text
MATCH: xor(both HMAC orientations)
```

The seal module's "DUAL-FOLD" label is literal: the key is the XOR of
both HMAC-SHA256 key/message orientations of the two stamps.

### 6. Unseal the mission key

```python
import hashlib, hmac, zipfile, re

ref    = "f988a2519ae9da9a"      # subtitle seal ref
marker = "ede810200e"            # FLAC LSB marker

fold1 = hmac.new(marker.encode(), ref.encode(), hashlib.sha256).digest()
fold2 = hmac.new(ref.encode(), marker.encode(), hashlib.sha256).digest()
key = bytes(a ^ b for a, b in zip(fold1, fold2))

with zipfile.ZipFile("sortie_0417.mp4") as z:
    ct = z.read("mission_key.sealed")

plain = bytes(b ^ key[i % 32] for i, b in enumerate(ct))
print(plain.decode())
```

