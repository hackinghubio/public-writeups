# Exfil-bration — Writeup

## Challenge Description

> A suspected insider threat exfiltrated sensitive cryptographic material
> just before going offline. All that remains is a packet capture pulled
> from the border tap, a stock photo recovered from the internal wiki
> server, a forensic export of the suspect's SQLite artefact database, and
> an encrypted message found on their workstation. Recover the plaintext.

---

## Difficulty Justification

**Insane** — four chained layers, each requiring a different discipline, and
every layer contains decoys that silently corrupt naive solutions:

| Layer | Artefact | Discipline | Decoy |
|---|---|---|---|
| 1 | `traffic.pcap` | Network forensics | fake exfil session answering a real CDN IP |
| 2 | `photo.png` | Steganography | decoy legacy keys inside the hidden archive |
| 3 | `evidence.db` | Artefact analysis | decoy fragments that assemble a *complete but wrong* RSA key; decoy flag string in the logs |
| 4 | `message.enc` | Cryptography | wrong key fails with a plain OAEP error |

---

## Environment Overview

All four artefacts are **static files** bundled in `exfilbration.zip` — no
running service required.

| File | Role |
|------|------|
| `traffic.pcap` | DNS exfiltration capture (Layer 1) |
| `photo.png` | LSB steganographic carrier image (Layer 2) |
| `evidence.db` | SQLite DB with XOR-encoded RSA fragments (Layer 3) |
| `message.enc` | RSA-OAEP-encrypted flag (Layer 4) |

---

## Intended Exploit Path

### Step 1 — Extract the ZIP password from DNS traffic

Open `traffic.pcap` in Wireshark and apply:

```
dns.qry.name contains "phantom-internal"
```

Most queries resolve to real CDN addresses. The suspicious ones resolve to
`10.0.0.1` (non-routable) and carry structured subdomain labels:

```
<session_id>-<index>-<total>.<hex_chunk>.updates.phantom-internal.net
```

**Trap:** there are TWO structured sessions. The decoy (`deadbeef-00-05...`)
answers with `142.250.80.14` — a real Google CDN address — and its chunks
are random hex. It appears *after* the real session, so naive reassembly
that ignores the answer IP collects only decoy chunks and fails to decode.

Filter by the rogue answer:

```bash
tshark -r traffic.pcap \
  -Y 'dns.qry.name contains "phantom-internal" && dns.a == 10.0.0.1' \
  -T fields -e dns.qry.name
```

Reassemble the hex chunks in index order, then hex-decode:

```python
import re, binascii

lines   = [...]   # one qname per line from tshark
pattern = re.compile(r'[a-f0-9]{8}-(\d+)-\d+\.([a-f0-9]+)\.', re.I)
matches = sorted(pattern.findall(' '.join(lines)), key=lambda m: int(m[0]))
hex_pw  = ''.join(m[1] for m in matches)
password = binascii.unhexlify(hex_pw).decode()
```

**Result:** a 20-character base64url password string.

---

### Step 2 — Extract the hidden archive from the PNG

Run `zsteg photo.png` (or `stegoveritas`) — both flag LSB anomalies in the
red channel.

**Manual extraction:**

Read the LSB of every pixel's red channel. First 32 bits = big-endian
length. That many more bits = the raw payload.

Payload layout:

```
PHNTM\x01  [6-byte magic]
<uint32-BE encrypted_zip length>
<XOR-encrypted ZIP bytes>
```

Decrypt with `key = sha256(password)[:16]`:

```python
import struct, hashlib
from PIL import Image

derived_key = hashlib.sha256(password.encode()).digest()[:16]
img    = Image.open('photo.png').convert('RGB')
pixels = list(img.getdata())
bits   = ''.join(str(px[0] & 1) for px in pixels)

length  = int(bits[:32], 2)
payload = bytes(int(bits[32 + i*8 : 40 + i*8], 2) for i in range(length))

assert payload[:6] == b'PHNTM\x01'
enc_len = struct.unpack('>I', payload[6:10])[0]
enc_zip = payload[10:10 + enc_len]

dec_zip = bytes(b ^ derived_key[i % 16] for i, b in enumerate(enc_zip))
```

Open `dec_zip` as a ZIP. It contains **two** files:

* `next_step.json` — the genuine hint:

  ```json
  {
    "next_step": "evidence.db",
    "table": "artifacts",
    "note": "Fragments are XOR-encoded. Key: sha256(zip_password)[:16]"
  }
  ```

* `legacy_passwords.txt` — a **decoy** rotation history listing
  `SpectrumKey2023!`, `SpectrumKey2024!`, `SpectrumKey2025!`.
  None of these decode the database fragments.

---

### Step 3 — Reassemble the RSA private key from SQLite

```bash
sqlite3 evidence.db '.tables'
# → artifacts  network_sessions  system_events
```

Query the artifacts table:

```sql
SELECT id, label, seq, total, length(data) FROM artifacts
WHERE label='phantom_frag' ORDER BY seq, total;
```

Rows with `label='phantom_frag'` split into **two families**:

| total | seq values | fragment size | verdict |
|---|---|---|---|
| `8` | 0..7 | ~210 bytes | **real** — the actual private key |
| `4` | 0..3 | ~420 bytes | **decoy** — a second, complete RSA key |

**Traps:**

* Concatenating *everything* (`WHERE label='phantom_frag' AND seq IS NOT
  NULL`) interleaves both families and produces a corrupt PEM.
* Concatenating only the `total=4` family yields a *valid* RSA-2048 private
  key that imports cleanly — but decrypting `message.enc` with it fails
  with an OAEP "Incorrect decryption" error.

The genuine set is uniquely identified by `total=8`:

```python
import sqlite3

conn = sqlite3.connect('evidence.db')
rows = conn.execute(
    "SELECT data FROM artifacts "
    "WHERE label='phantom_frag' AND seq IS NOT NULL AND total=8 "
    "ORDER BY seq"
).fetchall()
conn.close()
encoded = b''.join(r[0] for r in rows)
```

The XOR key is discoverable inside the artefact itself — browse
`system_events`:

```
2024-08-15 02:20:15  keymgmt  Evidence export tool still uses legacy
                            fragment encoder key: SpectrumKey2026!  INFO
```

Decode with `key = b'SpectrumKey2026!'`:

```python
XOR_KEY = b'SpectrumKey2026!'
pem = bytes(b ^ XOR_KEY[i % len(XOR_KEY)] for i, b in enumerate(encoded))
```

`pem` is a valid RSA-2048 PEM private key (1674 bytes).

*Side note:* a decoy "flag" is planted in `system_events`
(`flag{dns_tunne1s_ar3_sup3r_s3cret}`) — it is not the answer.

---

### Step 4 — Decrypt the flag

```python
from Crypto.PublicKey import RSA
from Crypto.Cipher   import PKCS1_OAEP

key    = RSA.import_key(pem)
cipher = PKCS1_OAEP.new(key)

with open('message.enc', 'rb') as f:
    ct = f.read()

print(cipher.decrypt(ct).decode())
```
