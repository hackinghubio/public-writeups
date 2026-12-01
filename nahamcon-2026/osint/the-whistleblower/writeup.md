# Challenge Writeup

## Challenge Description

> A pseudonymous whistleblower has disclosed materials relating to the "Nightlight Incident"
> through an anonymizing email relay. The archive handed to you contains an intercepted
> notification email with headers intact, a scraped development forum thread, a partial desktop
> capture, and a public key excerpt.
>
> Identify the source's true origin, verify their cryptographic identity, determine where they
> are, and locate where they stored their final evidence.
>
> Format: `flag{...}`

---

## Solution Walkthrough

### Step 1 — Analyzing the Email Headers

Inspecting `leak.eml`, the email appears at first glance to originate from a relay service. Both the `Return-Path` and the `DKIM-Signature` (`d=` field) point to `outbound-mail-service.com`, which serves as a decoy domain leading to a dead end.

To trace the true origin, we analyze the `Received:` headers from **bottom to top** (since headers are appended chronologically at each network hop):

```
Received: from relay.internal-network.local ([172.16.94.12])

```

Because `172.16.94.12` is an RFC 1918 private IP address, geolocation is not possible. However, the sender identity is specified in both the `From` field and the `Received-SPF` header:

```
From: =?UTF-8?B?UmVnaW5hIEFsZGVybWFu?= <r.alderman@whistledangling.site>

```

Decoding the UTF-8 encoded string yields the display name **Regina Alderman**. Crucially, the `Message-ID` header—which is rarely modified by downstream relays—reveals the authentic originating domain:

```
Message-ID: <20250918064720.7Mx4Pm.ZK9@relay.whistledangling.site>

```

This confirms that the email originated from **`whistledangling.site`**.

---

### Step 2 — Verifying the Cryptographic Identity

The body of the email includes a 40-character hexadecimal key fingerprint, mentioning that the corresponding public key was transmitted separately. The provided archive includes `pubkey.asc` for verification.

We import the key and verify its fingerprint against the address:

```bash
$ gpg --import pubkey.asc
$ gpg --fingerprint r.alderman@whistledangling.site

```

The key fingerprint matches the string from the email, confirming that the relay sender and the forum user `r_alderman` share the same cryptographic identity.

---

### Step 3 — Reconstructing the Timeline & Timezone Offset

The forum dumps contain mixed UTC and CET timestamps. An anchor post clarifies the relationship between the two:

```
[2025-09-09 07:54 CET] r_alderman:
Yeah, the weekly purge hits around 06:00 UTC which is 08:00 for us.

```

Since 06:00 UTC corresponds to 08:00 local time, the user's location observes a **UTC+2** offset. Given the September date, the target is operating under Daylight Saving Time (Central European Summer Time / CEST, offset +2) rather than standard time (CET, offset +1). This is reinforced by the email timestamp (06:47 UTC), referenced in a Sep 12 forum post as sent "yesterday morning."

---

### Step 4 — Triangulating the Geographic Location

Multiple OSINT data points point to a specific target location:

| Source | Evidence |
| --- | --- |
| **Forum (Sep 6)** | References "Amsterdam," regional tram schedules, and Vondelpark |
| **Forum (Sep 3)** | Mentions a "canal-side cafe" |
| **Forum (Sep 17)** | Frames Frankfurt as a remote fallback route rather than a primary location |
| **Screenshot EXIF** | Contains GPS coordinates: `52.3676, 4.9041` |
| **Terminal Prompt** | Displays hostname `regina@ams-node-1` |

The target city is **Amsterdam** (represented by the location code `ams`). Frankfurt is an intentional red herring used only as a backup server node.

---

### Step 5 — Retrieving the Flag via DNS

A September 20 forum post hints at the location of the secret record:

```
Hmm, where's everyone storing their recovery material these days?
The old documentation vault is deprecated. I picked a spot based on
what makes sense for where I am - others should do the same.

```

Combining our derived parameters—city code (`ams`), timezone offset (`utc2`), and base domain (`whistledangling.site`)—gives the candidate TXT record hostname: `ams-utc2.whistledangling.site`.

Querying the DNS record:

```bash
$ dig +short TXT ams-utc2.whistledangling.site
```

---

### Decoy DNS Records

Three false DNS records were configured to penalize guessing attempts:

| Record | Decoded Output | Analysis |
| --- | --- | --- |
| `ams-utc1.whistledangling.site` | `"Hello world"` | Trap for failing to account for Daylight Saving Time (UTC+1 vs UTC+2) |
| `frankfurt-utc1.whistledangling.site` | `"test data"` | Decoy city referenced in forum discussions |
| `backup.whistledangling.site` | `"decoy resource"` | General distraction record |

The `ams-utc1` entry specifically targets miscalculations regarding summer time, yielding valid-looking Base64 data to mislead players who missed the +2 offset.

---

## Tools Required

| Tool | Purpose | Notes |
| --- | --- | --- |
| **Text Editor / `less**` | EML header inspection | Analyzing `Received:` trace headers bottom-up |
| **GnuPG (`gpg`)** | Key management & verification | Validating public key fingerprints |
| **`dig` / `nslookup**` | DNS enumeration | Fetching TXT records |
| **`exiftool`** | Metadata analysis | Extracting embedded GPS coordinates |
| **CyberChef** | Utility decoding | Decoding decoy Base64 strings |
| **Mapping Software** | Geolocation verification | Plotting GPS coordinates |

---