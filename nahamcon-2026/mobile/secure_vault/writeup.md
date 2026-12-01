## CobaltVault

## Description

A notes app with offline sync and a PIN lock. Nothing about it looks unusual, until you start asking what that PIN is actually protecting.

## Exploitation

First of all we have to install the app and see how it looks. After installing and opening it, it's just a simple notes app with a login
page asking for a PIN.

<img width="343" height="715" alt="image" src="https://github.com/user-attachments/assets/6a755631-26ec-46d9-b517-dc15e8236b07" />

We don't know the pin, so we start analyzing the apk with `jadx-gui` to see what's going on. `MainActivity` is just Compose
boilerplate, `onCreate` does nothing interesting. The class that matters is `com.cobalt.notes.NativeBridge`, the kotlin decryption of the `MainActivitykt` and `NoteEntrykt` to further understand the app.  

<img width="943" height="447" alt="image" src="https://github.com/user-attachments/assets/a68ff8ea-5610-47ed-8b2b-c8eb2d592934" />

Five native functions, all backed by `libcobalt`. `AppLockScreen` calls `syncLocalState(pin.toByteArray())` on whatever you type,
and if that comes back true the same pin bytes get passed along as a `sessionKey`.

<img width="943" height="448" alt="image" src="https://github.com/user-attachments/assets/44eedbb3-8d64-4b81-86b2-2760b24be05a" />
`AppLockScreen` calling `syncLocalState`, then `function1.invoke(bytes)`, that function1 is `onUnlocked`. Same file, NotesScreen right
below takes that as sessionKey

After a successful pin, `sessionKey` gets passed down to the notes list. Tapping a note to preview it normally just shows that note’s own content, but the one tagged `SYNCED`, `Backup Archive`, instead calls `restoreBackupBlob(sessionKey)` and shows whatever that returns.

```
package com.cobalt.notes;

-----SNIP---
\u0006\b\n\u0000\u001a\u0004\b\u0003\u0010\u0004¨\u0006\u0005"}, d2 = {"demoEntries", "", "Lcom/cobalt/notes/NoteEntry;", "getDemoEntries", "()Ljava/util/List;", "app"}, k = 2, mv = {2, 2, 0}, xi = AndroidUiModes.UI_MODE_NIGHT_MASK)
public final class NoteEntryKt {
    private static final List<NoteEntry> demoEntries;

    public static final List<NoteEntry> getDemoEntries() {
        return demoEntries;
    }

    static {
        DefaultConstructorMarker defaultConstructorMarker = null;
        demoEntries = CollectionsKt.listOf((Object[]) new NoteEntry[]{new NoteEntry("wifi", "Wi-Fi Password", "Home network", "Network: CobaltHome_5G   Pass: willow-harbor-42", ColorKt.Color(4281944491L), null, 32, null), new NoteEntry("groceries", "Grocery List", "Updated Tue", "Milk, eggs, basil, parmesan, coffee beans, olive oil", ColorKt.Color(4281236786L), 0 == true ? 1 : 0, 32, null), new NoteEntry("flight", "Flight Confirmation", "Delta DL 1920", "Seat 14C, Gate B22, Boarding 6:40 AM", ColorKt.Color(4279592384L), null, 32, null), new NoteEntry("books", "Book Recommendations", "From Sam", "The Left Hand of Darkness, Klara and the Sun, Piranesi", ColorKt.Color(4285143962L), null, 32, null), new NoteEntry("standup", "Standup Notes", "Team sync", "Ship v2.3 Friday, fix sync retry bug, review PR #482", ColorKt.Color(4293284096L), null, 32, defaultConstructorMarker), new NoteEntry("archive", "Backup Archive", "Synced from cloud", null, ColorKt.Color(4283723386L), EntryKind.SYNCED, defaultConstructorMarker)});
    }
}
```
<img width="943" height="447" alt="image" src="https://github.com/user-attachments/assets/5336c4c9-fb36-4a85-b965-3a6da93cdd54" />

<img width="943" height="450" alt="image" src="https://github.com/user-attachments/assets/7e555a48-7695-4515-a483-38814431e30f" />

So the pin check and the flag both live inside `libcobalt.so`, that means we have to decompile the apk using `apktool` or `unzip` to extract the main source from `lib/x86_64` directory.

```
└─$ apktool d cobaltvault.apk
Picked up JAVA_TOOL_OPTIONS: -Djava.net.preferIPv4Stack=true
I: Using Apktool 2.7.0-dirty on cobaltvault.apk
I: Loading resource table...
I: Decoding AndroidManifest.xml with resources...
I: Loading resource table from file: /home/abzeesec/.local/share/apktool/framework/1.apk
I: Regular manifest package...
I: Decoding file-resources...
I: Decoding values */* XMLs...
I: Baksmaling classes.dex...
I: Baksmaling classes2.dex...
I: Baksmaling classes3.dex...
I: Copying assets and libs...
I: Copying unknown files...
I: Copying original files...
I: Copying META-INF/services directory
---------------------------------------------------------------------
└─$ file libcobalt.so                                                                                                   libcobalt.so: ELF 64-bit LSB shared object, x86-64, version 1 (SYSV), dynamically linked, for Android 24, built by NDK r28c (13676358), BuildID[sha1]=77376386230ef5a02c114354777d5bac374c048d, stripped
----------------------------------------------------------------------
└─$ nm -D libcobalt.so
                 U __cxa_atexit@LIBC
                 U __cxa_finalize@LIBC
0000000000001190 T JNI_OnLoad
                 U memcpy@LIBC
                 U __memcpy_chk@LIBC
                 U __register_atfork@LIBC
                 U __stack_chk_fail@LIBC
```

Only JNI_OnLoad is exported, that is expected since everything else got stripped down to local symbols, nothing to just grep for by name. We can continue analysis using ghidra to see what what more we can uncover.

<img width="943" height="512" alt="image" src="https://github.com/user-attachments/assets/e0fe928f-7aec-456e-bf6e-7002279caee2" />

Standard `RegisterNatives` pattern, builds a `JNINativeMethod[5]` array on the stack and registers it. Clicked through each entry and matched it up against the strings Ghidra already resolved in `.rodata` to get the full `name/signature/address` mapping.

<img width="1064" height="712" alt="image" src="https://github.com/user-attachments/assets/47faad62-a6fe-41a1-9062-61765e0e6fab" />

<img width="1301" height="854" alt="image" src="https://github.com/user-attachments/assets/dcb59b2a-1e70-4351-97a9-3c76e8288eef" />

<img width="1306" height="866" alt="image" src="https://github.com/user-attachments/assets/657eb4e0-c832-47d6-b5db-fd93acb42096" />

Now we fully have their function we can look into.

| name | signature | handler |
|---|---|---|
| syncLocalState | ([B)Z | FUN_00101220 |
| restoreBackupBlob | ([B)[B | FUN_00101290 |
| computeDeviceFingerprint | ([B)[B | FUN_00101360 |
| isFeatureEnabled | ([B)Z | FUN_00101430 |
| loadBundledTheme | ()[B | FUN_001014a0 |

`syncLocalState` is the pin check, `restoreBackupBlob` is what actually decrypts the content and gives us the flag. Starting with `syncLocalState` first since that’s what’s gating us from even getting into the app, figure out the pin, then move on to `restoreBackupBlob` for the actual content.

<img width="1909" height="899" alt="image" src="https://github.com/user-attachments/assets/e15b4874-0ef0-44aa-8b6f-85d1762890df" />

The real check is in another function, `FUN_00101530`, clicked into the reference to open it. Turns out it zero-pads whatever you typed to 16 bytes, treats that as four `u32s`, runs them through a round function, then compares against something built from two 16-byte blobs in `.rodata` XOR’d together.

<img width="1920" height="917" alt="image" src="https://github.com/user-attachments/assets/ae2c5f4e-58a6-4656-87d1-70647f3f9ef4" />

```
for (r = 0; r < 4; r++)
for (i = 0; i < 4; i++) {
w[i] = rotl(w[i], ROT[r]);
w[i] += ADD[r];
w[i] ^= XOR[r];
}
```
Clicking the `DAT_` label in Ghidra’s listing pane shows the raw bytes right there, like `DAT_00100750` above. Good enough to read a few of them off by hand, but for the full `.rodata` dump I used objdump instead, less chance of misreading a byte across dozens of them.

```
└─$ objdump -s -j .rodata libcobalt.so

libcobalt.so:     file format elf64-x86-64

Contents of section .rodata:
 06b0 69734665 61747572 65456e61 626c6564  isFeatureEnabled
 06c0 00285b42 295b4200 64656661 756c745f  .([B)[B.default_
 06d0 7468656d 655f7631 00636f6d 70757465  theme_v1.compute
 06e0 44657669 63654669 6e676572 7072696e  DeviceFingerprin
 06f0 7400636f 6d2f636f 62616c74 2f6e6f74  t.com/cobalt/not
 0700 65732f4e 61746976 65427269 64676500  es/NativeBridge.
 0710 285b4229 5a007265 73746f72 65426163  ([B)Z.restoreBac
 0720 6b757042 6c6f6200 6c6f6164 42756e64  kupBlob.loadBund
 0730 6c656454 68656d65 0028295b 42007379  ledTheme.()[B.sy
 0740 6e634c6f 63616c53 74617465 00000000  ncLocalState....
 0750 72e8f75a 66ce8b1e b12a6476 ec90cfcc  r..Zf....*dv....
 0760 5153fde1 4225b381 28793cef 249b5233  QS..B%..(y<.$.R3
 0770 b784a65d a135eeeb c4e242fa ae0d37d0  ...].5....B...7.
 0780 0b9c8a9c e6ccd712 f3600c70 097d9062  .........`.p.}.b
 0790 40dc2db2 1abb86fc ce53f57a 2d93e518  @.-......S.z-...
 07a0 293eb932 844182eb c97842f8 35752bb5  )>.2.A...xB.5u+.
 07b0 8df77792 426de87b 6fffb574 f7d34498  ..w.Bm.{o..t..D.
 07c0 568b684f 7c39bf6c 49104e74 be29415c  V.hO|9.lI.Nt.)A\
 07d0 7e2690b5 368395cc d7af416c 68c69ba9  ~&..6.....Alh...
 07e0 3a864630 b35f91c0 0c32df56 4fe8c6c7  :.F0._...2.VO...
 07f0 97966a53 4b20819c 47d8068d 5c8df4be  ..jSK ..G...\...
 0800 1ec5a2f1 e6631aae 0e0c37ff d147097e  .....c....7..G.~
 0810 5e19fde9 0cf9b483 8622421e 57a12862  ^........"B.W.(b
 0820 4173ce75 4c283a81 da55f607 bd8c2001  As.uL(:..U.... .
 0830 bb54aac4 b89dc868 ba37d9cc 21b2cece  .T.....h.7..!...
 0840 9f09b43c eb7e57a0 ea876622 1624d01b  ...<.~W...f".$..
 0850 08646435 9164e7a0 06aadd75 179d6d5c  .dd5.d.....u..m\
 0860 b76f7b4a c822004b 05191f87 a657c728  .o{J.".K.....W.(
 0870 b0dcd418 43030da0 4d47dd58 9360da71  ....C...MG.X.`.q
 0880 29072c6a 1d16d7e8 cd6f09fd 22027e9f  ).,j.....o..".~.
 0890 07000000 0d000000 11000000 17000000  ................ ROT: 7,13,17,23
 08a0 1b1b1b1b 00000000 00000000 00000000  ................ XOR constants
 08b0 6bcaeb85 35aeb2c2 2febd427 b1675616  k...5.../..'.gV. ADD constants, first one 0x9e3779b9
 08c0 b979379e 157c4a7f 4d7a29b5 e9c4561b  .y7..|J.Mz)...V.
 08d0 00080109 020a030b 040c050d 060e070f  ................
 -----SNIP----
```

`0x9e3779b9` is the golden ratio constant from `TEA/XTEA`. The rest of the `ADD/XOR` words are just `Murmur3` `fmix32` and `SplitMix32`
constants reused as filler, nothing cryptographic about them, just scrambling. `Rotate/add/xor` are all reversible, so no need to
bruteforce, just run it backwards from the unmasked target.
Next, `restoreBackupBlob`, `FUN_00101290`. Same wrapper shape as before, pulls the array, calls the real function, builds a byte
array out of the result.

<img width="1910" height="858" alt="image" src="https://github.com/user-attachments/assets/68045065-5654-49d9-b391-fa4f7ae54152" />

`FUN_001015e0` does the actual work, pads the input to 16 bytes then SHA-256’s it into a 32-byte key. There’s a full SHA-256 compiled in, you can tell from the real IV words, they sit in `.rodata` as `67e6096a 85ae67bb` and so on, byte-swap each word since it’s stored little-endian and you get `6a09e667 bb67ae85`, the actual SHA-256 IV. That key feeds a real AES-256, the S-box `63 7c 77 7b f2 6b 6f c5` sits right after the SHA tables, and the round key buffer is 240 bytes which lines up with AES-256. It CBC-decrypts a 48-byte blob and strips PKCS7 padding. IV and ciphertext are masked the same way as the pin, two halves XOR’d together in `.rodata`.

<img width="943" height="401" alt="image" src="https://github.com/user-attachments/assets/91bbda70-fa5d-4a91-bfd3-ddae71f352d0" />

So the pin does two jobs. `syncLocalState` checks it against the masked constant to unlock the app, and the same pin bytes get
hashed into the key that decrypts the backup blob. Recover the pin by undoing the round function, then just replicate what the lib
does, sha256 for the key, AES-256-CBC, strip the pad.

## Solve Script

```
import struct, hashlib
from Crypto.Cipher import AES

pin_a = bytes.fromhex("72e8f75a66ce8b1eb12a6476ec90cfcc")
pin_b = bytes.fromhex("5153fde14225b38128793cef249b5233")

iv_a = bytes.fromhex("b784a65da135eeebc4e242faae0d37d0")
iv_b = bytes.fromhex("0b9c8a9ce6ccd712f3600c70097d9062")

ct_a = bytes.fromhex("40dc2db21abb86fcce53f57a2d93e518"
                      "293eb932844182ebc97842f835752bb5"
                      "8df77792426de87b6fffb574f7d34498")
ct_b = bytes.fromhex("568b684f7c39bf6c49104e74be29415c"
                      "7e2690b5368395ccd7af416c68c69ba9"
                      "3a864630b35f91c00c32df564fe8c6c7")

ROT = (7, 13, 17, 23)
ADD = struct.unpack("<4I", bytes.fromhex("b979379e157c4a7f4d7a29b5e9c4561b"))
XOR = struct.unpack("<4I", bytes.fromhex("6bcaeb8535aeb2c22febd427b1675616"))

xor = lambda a, b: bytes(x ^ y for x, y in zip(a, b))
M = 0xffffffff
ror = lambda x, n: ((x >> n) | (x << (32 - n))) & M

def unmix(w):
    for i in (3, 2, 1, 0):
        w ^= XOR[i]
        w = (w - ADD[i]) & M
        w = ror(w, ROT[i])
    return w

target = struct.unpack("<4I", xor(pin_a, pin_b))
pin = struct.pack("<4I", *[unmix(w) for w in target]).rstrip(b"\x00")
print("[+] pin:", pin.decode())

iv = xor(iv_a, iv_b)
ct = xor(ct_a, ct_b)
key = hashlib.sha256(pin[:16].ljust(16, b"\x00")).digest()

pt = AES.new(key, AES.MODE_CBC, iv).decrypt(ct)
pt = pt[:-pt[-1]]
print("[+] flag:", pt.decode())
--------------------------------------------------------
└─$ python3 solve.py
[+] pin: S3cur3v4ult&4202
[+] flag: flag{54f87968ed307fd87122abe70ab52846}
```

The recovered pin can then be use to unlock the vault.

<img width="333" height="722" alt="image" src="https://github.com/user-attachments/assets/8b1bc872-cfde-4475-af16-a0327e00b9d3" />
