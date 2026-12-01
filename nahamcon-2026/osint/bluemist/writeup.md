# Challenge Writeup

## Challenge Description

> An adversary operating under the handle _thedev46_ has gone to great lengths to sanitize their
> digital footprint. Despite their efforts, threat intelligence suggests they still maintain a couple of
> secondary accounts to pass directives to APT groups.
>
> Locate the adversary's remaining accounts, reconstruct their trail, and retrieve the hidden flag
> within their shared communications.
>
> Format: `flag{...}`

---

## Solution Walkthrough

### Step 1 — Identifying Associated Accounts via Handle

To determine which social media profiles are linked to the target handle, we can utilize an OSINT enumeration tool such as [Sherlock.](https://github.com/sherlock-project/sherlock)

```bash
$ sherlock thedev46              
[*] Checking username thedev46 on:

[+] Bluesky: https://bsky.app/profile/thedev46.bsky.social
[+] F3.cool: https://f3.cool/thedev46/
[+] TikTok: https://www.tiktok.com/@thedev46
[+] Xbox Gamertag: https://xboxgamertag.com/search/thedev46
[+] Pinterest: https://www.pinterest.com/thedev46/
[+] BabyRu: https://www.baby.ru/u/thedev46

[*] Search completed with 6 results
```
Sherlock returned six associated profiles. Among these, the Bluesky account immediately stood out as the most relevant, closely aligning with the theme of the challenge.

---

### Step 2 — Inspecting the Profile

Navigating to the Bluesky profile for thedev46 (Astro Bistro Castro), we reviewed the user's recent posts and replies; however, none of them contained the flag directly. Shifting our focus to the user bio, we uncovered a personal blog link alongside an unusual payment address string.

---

### Step 3 — Decoding the Flag

The bio listed the following note:

    "For Payment: U.C5EC0QFC%62UCE%6.CCO.CF46:/6UW6HL6D56IOC3ECY C 47TZC2/C"

Recognizing that this string did not resemble a valid financial address, we treated it as encoded text. Pasting the string into CyberChef and applying a From Base45 decoding operation successfully uncovered the flag.

---

## Tools Required

| Tool | Purpose | Notes |
|---|---|---|
| Web browser | Profile reconnaissance | No account required |
| CyberChef | Decoding obfuscated text | Used From Base45 recipe |
| sherlock | Social media account enumeration | Any equivalent OSINT tool works |

---