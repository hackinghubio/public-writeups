# Challenge Writeup

## Challenge Description

> We’ve located the informant’s primary social account, but they’ve already pivoted to a new
> communication channel. Trace their digital footprint to intercept their active discussions before
> they strike again.
>
> Format: `flag{...}`

---

## Solution Walkthrough - Method 1

### Step 1 — Gathering Intelligence from the Profile

Inspecting thedev46's Bluesky bio reveals a personal blog URL: https://thedev46.netlify.app. Upon visiting the link, we observe that the site has been seized.

Returning to the user's posts and replies, several messages mention a recurring term: binary.exe [chapter #]. It appears the informant is attempting to communicate with an APT group leader.

---

### Step 2 — Identifying the Secondary Communication Channel

Further investigation indicates that references to binary.exe point toward Pastebin. Specifically, one Bluesky post highlights Chapter 12:

    "binary.exe is now more secure, check chapter 12 i've dropped new info. Here is the password: NEgRhN1J"

The string NEgRhN1J resembles a Pastebin URL endpoint path.

---

### Step 3 — Inspecting the Pastebin Payload

Navigating to the Pastebin endpoint reveals a message disclosing their updated communication channel:

    "Our primary command-and-control infrastructure has been compromised and seized by federal law enforcement. Operational security prevents us from transmitting intelligence regarding our next target through standard channels. I have established a temporary, unverified fallback relay here: https://comfy-mouse.netlify.app/. Report to the channel for further directives."

The message directs us to their newly deployed fallback relay.

---

### Step 4 - Retrieving the Flag

Navigating to the fallback communication portal ([https://comfy-mouse.netlify.app/](https://comfy-mouse.netlify.app/)), we can view the logs between the informant and the APT group leader, where the flag is exposed in plaintext within the exchange.

---

## Tools Required

| Tool | Purpose | Notes |
|---|---|---|
| Web browser | Reconnaissance and web navigation | Used to review profiles, Pastebin entries, and relay logs |

---