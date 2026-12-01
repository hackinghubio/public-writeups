# Challenge Writeup — GHOSTCORE

## Summary

`downloads/ghostcore_evidence.zip` contains a firmware image (`firmware.bin`)
and a raw memory acquisition (`memory.raw`) taken from the same network
appliance right after an unexplained reboot. Neither file incriminates
anything on its own: the firmware's startup sequence looks almost entirely
normal, and the ~40-process memory snapshot is mostly ordinary embedded-Linux
daemons. The two artifacts only give up the story when you use an identifier
found in one to pivot into the other, and back again — six times.

Unzip the package and work from `ghostcore/` as the root for every path below.

## Step 1 — Identify and extract the firmware image

```bash
file firmware.bin
```
```
firmware.bin: gzip compressed data, was "firmware.bin", last modified: ..., max compression, ...
```

```bash
mkdir fw && tar xzf firmware.bin -C fw
find fw -maxdepth 2
```
```
fw/firmware
fw/firmware/bin
fw/firmware/etc
fw/firmware/lib
fw/firmware/sbin
fw/firmware/usr
fw/firmware/www
```

## Step 2 — Find the persistence hook

Everything under `etc/init.d/` looks like a normal startup script — except
one:

```bash
cat fw/firmware/etc/init.d/S47network
```
```
#!/bin/sh

case "$1" in
    start)
        /usr/sbin/networkd &
        /usr/lib/libdiag-helper.so &
        ;;
    stop)
        killall networkd 2>/dev/null
        ;;
    *)
        echo "Usage: $0 {start|stop}"
        ;;
esac
```

`networkd` starting makes sense. Backgrounding `libdiag-helper.so` directly
as if it were an executable does not — shared objects don't normally get
launched from an init script.

## Step 3 — Analyze `libdiag-helper.so`

```bash
file fw/firmware/lib/libdiag-helper.so
strings fw/firmware/lib/libdiag-helper.so
```
```
fw/firmware/lib/libdiag-helper.so: ELF 64-bit LSB shared object, ARM aarch64, version 1 (SYSV), statically linked, no section header
libdiag-helper.so
vendor_diag_init
vendor_diag_poll
vendor_diag_report
build_id=GX-82A19
module=diag-helper
version=4.8.17
session-prefix=GC-
KEY_PART_1=3A72D91FA6C4E805
/tmp/.diag.sock
diag_channel_open
diag_channel_close
```

Two pivots out of this file:

- `build_id = GX-82A19`
- `KEY_PART_1 = 3A72D91FA6C4E805`

(`fw/firmware/lib/libupnp-helper.so` and `libntp-shim.so` carry their own
`build_id=GX-11020` / `GX-77341` strings — grab either first and you'll find
nothing matching in memory. They're unrelated modules.)

## Step 4 — Pivot into memory using the build ID

```bash
grep -a -c 'GX-82A19' memory.raw
grep -a -B2 'GX-82A19' memory.raw
```
```
1
=== ENVIRON pid=421 ===
PATH=/usr/bin:/bin:/usr/sbin:/sbin
DIAG_MODULE_BUILD=GX-82A19
```

`GX-82A19` appears exactly once in the entire capture, and it's tagged
`pid=421`. (Four other `ENVIRON` blocks carry random `GX-xxxxx`-shaped
strings under other PIDs — decoys that never correlate to anything.)

## Step 5 — Confirm the process and pull its session ID

```bash
grep -a -A1 'CMDLINE pid=421' memory.raw
grep -a -A5 'HEAP pid=421' memory.raw
```
```
=== CMDLINE pid=421 ===
/usr/bin/netdiag --mode=diagnostic

=== HEAP pid=421 ===
session=GC-91F4C8
channel=diag
mode=interactive
peer=185.44.19.203:8443
```

The command line (`netdiag --mode=diagnostic`) looks like routine vendor
diagnostics. Its heap says otherwise: `session=GC-91F4C8`. (The process list
also contains `diagd` and `netdiagd` on other PIDs, deliberately similar
names — check their `HEAP`/`ENVIRON` blocks and neither one has
`GX-82A19` or a session tied to `185.44.19.203`; they're both dead ends.)

Pivot: **`session = GC-91F4C8`**, **`pid = 421`**.

## Step 6 — Network correlation

```bash
grep -a '421' memory.raw | grep ESTABLISHED
```
```
tcp   10.0.0.42:49172    185.44.19.203:8443   421   ESTABLISHED
```

`pid=421`'s only outbound connection is `185.44.19.203:8443` — matching the
`peer=` field already found in its heap. A local diagnostics tool has no
business holding an open connection to an external host.

## Step 7 — Decode the command blob

The same `HEAP pid=421` block continues with a `cmd_blob`:

```bash
grep -a -A1 'cmd_blob:' memory.raw | tail -1
```
```
4c 32 4a 70 62 69 39 7a 61 43 41 74 59 79 41 69 5a 57 4e 6f 62 79 42 61 4d 6d 68 32 59 7a 4e 53 61 6d 49 7a 53 6d 78 59 4d 6c 4a 73 59 6b 64 73 4d 6c 70 59 53 6a 56 59 4d 30 34 77 57 56 64 6b 62 43 42 38 49 47 4a 68 63 32 55 32 4e 43 41 74 5a 43 42 38 49 43 39 77 63 6d 39 6a 4c 33 4e 6c 62 47 59 76 5a 6d 51 76 4e 79 49 3d
```

That's a hex dump of ASCII text, and the ASCII text is itself base64:

```bash
python3 -c "
h = open('/dev/stdin').read().split()
b = bytes(int(x,16) for x in h)
print(b.decode())
" <<< "4c 32 4a 70 62 69 39 7a 61 43 41 74 59 79 41 69 5a 57 4e 6f 62 79 42 61 4d 6d 68 32 59 7a 4e 53 61 6d 49 7a 53 6d 78 59 4d 6c 4a 73 59 6b 64 73 4d 6c 70 59 53 6a 56 59 4d 30 34 77 57 56 64 6b 62 43 42 38 49 47 4a 68 63 32 55 32 4e 43 41 74 5a 43 42 38 49 43 39 77 63 6d 39 6a 4c 33 4e 6c 62 47 59 76 5a 6d 51 76 4e 79 49 3d"
```
```
L2Jpbi9zaCAtYyAiZWNobyBaMmh2YzNSamIzSmxYMlJsYkdsMlpYSjVYM04wWVdkbCB8IGJhc2U2NCAtZCB8IC9wcm9jL3NlbGYvZmQvNyI=
```

Decode again:

```bash
echo 'L2Jpbi9zaCAtYyAiZWNobyBaMmh2YzNSamIzSmxYMlJsYkdsMlpYSjVYM04wWVdkbCB8IGJhc2U2NCAtZCB8IC9wcm9jL3NlbGYvZmQvNyI=' | base64 -d
```
```
/bin/sh -c "echo Z2hvc3Rjb3JlX2RlbGl2ZXJ5X3N0YWdl | base64 -d | /proc/self/fd/7"
```

`/proc/self/fd/7` is not a file on disk — it's a live file descriptor. The
payload was piped straight into a running process's own descriptor table,
never touching the filesystem, which is exactly why `firmware.bin` looked
clean: this stage never lived in firmware at all.

## Step 8 — Carve the RAM-resident ELF

```bash
grep -a -A5 'MAPS pid=421' memory.raw
```
```
=== MAPS pid=421 ===
addr_range              perms  path
00400000-00410000       r-xp   /usr/bin/netdiag
00420000-00430000       rw-p   [heap]
7f2a10000000-7f2a10003000   rwxp   [anon:memfd:ghostcore]
7f2a10010000-7f2a10020000 rw-p [stack]
```

`7f2a10000000-7f2a10003000` is `rwxp` and mapped from an anonymous `memfd` —
exactly the kind of region `memfd_create`-based execution leaves behind. Its
bytes are dumped right after the `ANON REGION pid=421` header in
`memory.raw`. Locate them and carve from the ELF magic:

```bash
python3 -c "
data = open('memory.raw','rb').read()
start = data.index(b'ANON REGION pid=421')
start = data.index(b'\x7fELF', start)
end = data.index(b'\n\n=== ', start)
open('ghostcore_payload','wb').write(data[start:end])
"
file ghostcore_payload
```
```
ghostcore_payload: ELF 64-bit LSB shared object, ARM aarch64, version 1 (SYSV), statically linked, no section header
```

(There's a second `\x7fELF` sequence elsewhere in the file, under a decoy
PID's anonymous region — it's a truncated 52-byte fragment that doesn't
carve into anything useful. Anchoring the search to the `pid=421` region
first avoids grabbing the wrong one.)

## Step 9 — Analyze the payload

```bash
strings ghostcore_payload
sha256sum ghostcore_payload
```
```
ghostcore_payload
memfd_create
GC-91F4C8
GHOSTCORE
KEY_PART_2=91F7A4C2D830B6E1
memory://ghostcore/config
beacon_interval=45
channel=diag
pUCM

bdde1dbbd4ccc193ed4e29ffe523b6c5d6c16af82f5ffe1970484f527c99f454  ghostcore_payload
```

(`pUCM` is incidental noise from the padding after the string table — not a
pivot, just what raw memory padding looks like next to real strings.)

The payload references its own session ID (`GC-91F4C8`, confirming this is
the right carve) and contains the second half of a key:
**`KEY_PART_2 = 91F7A4C2D830B6E1`**. The `memory://ghostcore/config` string
says the payload expects a secret from somewhere that isn't itself.

## Step 10 — Combine the keys and decrypt the sealed artifact

`libdiag-helper.so` (firmware, Step 3) had `KEY_PART_1`; the payload (Step 9)
has `KEY_PART_2`. Concatenated:

```
3A72D91FA6C4E805 + 91F7A4C2D830B6E1 = 3A72D91FA6C4E80591F7A4C2D830B6E1
```

`memory.raw` has one more block, tagged for exactly this PID:

```bash
grep -a -A5 'SEALED ARTIFACT' memory.raw
```
```
label=ghostcore_blob
associated_pid=421
cipher=xor-repeating
ciphertext_hex:
74097861107a7e1404161071166b797a77111472027b11764e32405531452c5e5d7c70716900000075757b3e215d465c5a547b701619720a770f395d2d52305d567c535b255e1c2e245a335137323a5041542542355d2c5c7e3213102f5331595c250a5f215457224b166344204a435c4a45235922517e46364d563a48502c435e365640216659292e5d793e6a5d44561658285e351a271d170c045e2742325e412a3d38365c52293753314d1a5154086b726b00000d7238
```

It says `cipher=xor-repeating`, and the key is the combined string, taken as
raw ASCII bytes:

```bash
python3 -c "
key = b'3A72D91FA6C4E80591F7A4C2D830B6E1'
data = bytes.fromhex('74097861107a7e1404161071166b797a77111472027b11764e32405531452c5e5d7c70716900000075757b3e215d465c5a547b701619720a770f395d2d52305d567c535b255e1c2e245a335137323a5041542542355d2c5c7e3213102f5331595c250a5f215457224b166344204a435c4a45235922517e46364d563a48502c435e365640216659292e5d793e6a5d44561658285e351a271d170c045e2742325e412a3d38365c52293753314d1a5154086b726b00000d7238')
print(bytes(b ^ key[i % len(key)] for i, b in enumerate(data)).decode())
"
```
```
GHOSTCORE SESSION RECORD

session=GC-91F4C8
device=GW-1837
module=diag-helper

execution:
  method=memfd
  persistence=true

firmware_hook:
/etc/init.d/S47network

recovery_id=RC-7A91
```

## Step 11 — Verify against firmware

The record's `firmware_hook` points straight back at Step 2's
`/etc/init.d/S47network`, and its `device`/`module` match what's already
known. One more firmware file closes the loop independently:

```bash
cat fw/firmware/etc/diag.conf
```
```
# VendorOS diagnostics configuration
module_id=GX-82A19
module_name=diag-helper
poll_interval=30
report_endpoint=https://updates.internal/diag
telnet_console=disabled
```

`module_id=GX-82A19` matches the build ID from Step 3/4 exactly — the
firmware's own configuration confirms the module memory identified is the
one actually installed, not a coincidence of ID reuse.

## Step 12 — Derive the flag

Nothing shipped in the package contains the flag in plaintext. It's derived
from five values recovered across both artifacts:

```
session_id        = GC-91F4C8
firmware_build_id = GX-82A19
sha256(payload)   = bdde1dbbd4ccc193ed4e29ffe523b6c5d6c16af82f5ffe1970484f527c99f454
recovery_id       = RC-7A91
persistence_path  = /etc/init.d/S47network
```

```bash
python3 -c "
import hashlib
inp = 'GC-91F4C8' + 'GX-82A19' + 'bdde1dbbd4ccc193ed4e29ffe523b6c5d6c16af82f5ffe1970484f527c99f454' + 'RC-7A91' + '/etc/init.d/S47network'
digest = hashlib.sha256(inp.encode()).hexdigest()
print('flag{ghostcore_' + digest[:16] + '}')
"
```
```
flag{ghostcore_051371534422275a}
```

## Flag

```
flag{ghostcore_051371534422275a}
```

## Root cause and how to fix it

The scenario models memory-resident, filesystem-evading malware persistence:
a single-line addition to a startup script launches a shared object that
itself has no independent malicious payload — it exists only to establish a
channel, pull a second-stage ELF into an anonymous `memfd`-backed mapping,
and execute it entirely in RAM. Nothing malicious ever touches the
filesystem after the initial firmware modification, so a filesystem-only
integrity check (hashing files against a known-good manifest) would have
caught the firmware change but told you nothing about what it actually did
at runtime — you need the memory acquisition for that. Conversely, the
memory acquisition alone identifies a suspicious process but not *how it got
there* or *whether it'll survive a reboot* — you need the firmware for that.

Fixes that would have caught this in production:
- **Firmware integrity verification at boot**, not just at flash time. A
  signed manifest of `/etc/init.d/*` contents (not just presence) would have
  flagged the one-line addition to `S47network` immediately.
- **Alert on `rwxp` anonymous mappings**, especially ones backed by `memfd`
  in a process that has no legitimate reason to JIT-compile or self-modify.
  This is one of the highest-signal, lowest-noise indicators of
  memory-only execution and is cheap to monitor continuously.
- **Egress allowlisting**, again: a diagnostics daemon holding an
  established connection to an arbitrary external IP on 8443 should never
  have been reachable in the first place.
- **Treat "add to startup" as a privileged, audited operation.** Whatever
  process modified `S47network` to background `libdiag-helper.so` should
  have required the same scrutiny as any other persistence mechanism —
  init scripts are a classic, boring, and effective place to hide.
- **Correlate firmware and memory evidence during triage by default,** not
  as an afterthought. Either artifact in isolation looks explainable; only
  together do they contradict the vendor's "unmodified firmware" claim.

