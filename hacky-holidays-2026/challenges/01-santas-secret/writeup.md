# Santa's Secret — Player Solution Guide

## Introduction

This guide explains how **Santa's Secret** was solved from beginning to end. It is intended for players to read after the event. Solution details are included, while final flag values are intentionally omitted.

The challenge introduces several fundamental web-security skills:

- Reading the HTML source returned by a server.
- Inspecting the live Document Object Model (DOM).
- Recognising and decoding base64 data.
- Identifying and recovering weak MD5 hashes.
- Repeating a decoding operation multiple times.
- Discovering sensitive pages that are not linked by the application.
- Inspecting a redirect response without automatically following it.

Players only needed a web browser for most of the challenge. Browser developer tools and a terminal made some stages easier. In archived HTTP examples, `$TARGET` represents the challenge origin used during the event.

The archive home page lists five records, but the introduction says that Santa has lost **seven secrets**. That difference is worth remembering as you work through the challenge.

---

## Flag 1: Inspecting HTML source

### Finding the record

Open the first archive entry, **Courier Note**, or browse directly to:

```text
/secret_one/
```

The visible page does not display a flag. It does, however, say that a courier annotation was recorded but is unavailable in the archive viewer.

### Looking behind the rendered page

A browser normally renders HTML rather than showing every character sent by the server. HTML comments are part of the response but are not displayed on the page.

View the page source using one of these methods:

- Right-click the page and choose **View Page Source**.
- Press `Ctrl+U` on Windows or Linux.
- Press `Option+Command+U` in many macOS browsers.
- Add `view-source:` before the page URL in the address bar.

Search the source for `flag{` or `Courier annotation`. Near the document panel you will find:

```html
<!-- Courier annotation: [flag value intentionally omitted] -->
```

### Flag

```text
[flag value intentionally omitted]
```

### What this teaches

An HTML comment is hidden from the visual page, not from the user. The browser must receive the comment before it can decide not to render it. Anyone can therefore inspect comments in the response.

In a production application, secrets, credentials, internal notes, and sensitive implementation details must never be included in an HTML response simply because they are placed inside comments.

---

## Flag 2: Inspecting the live DOM

### Finding the record

Return to the archive and open **Midnight Dispatch**, or visit:

```text
/secret_two/
```

This record says it is assembled by the archive terminal when opened and that some fields might not appear in the printed source copy.

That wording is a clue that JavaScript changes the page after the initial HTML has loaded.

### Source code versus the DOM

It helps to understand the difference between two browser views:

- **View Source** shows the original response received from the server.
- The developer tools **Elements** or **Inspector** panel shows the current DOM after JavaScript has run.

The plaintext flag is not present in the original response. Obfuscated JavaScript reconstructs it from transformed character values and creates a hidden `<span>` element at runtime.

Open the browser developer tools, select the **Elements** or **Inspector** tab, and search for `dispatch-note`. You should find:

```html
<span id="dispatch-note" hidden>[flag value intentionally omitted]</span>
```

The `hidden` attribute prevents the element from appearing visually, but its text remains available in the DOM.

You can also retrieve it from the developer-tools console:

```javascript
document.querySelector('#dispatch-note').textContent
```

Expected output:

```text
[flag value intentionally omitted]
```

### Flag

```text
[flag value intentionally omitted]
```

### What this teaches

JavaScript obfuscation makes code less convenient to read, but it is not a security boundary. If a browser can reconstruct a value, the user can inspect the result or debug the code that created it.

Production secrets should remain on the server and should only be returned after server-side authentication and authorisation checks.

---

## Flag 3: Decoding base64

### Finding the record

Open **Parcel Manifest**, or visit:

```text
/secret_three/
```

The page describes a transport-safe format called **Base 64** and displays this value:

```text
ZmxhZ3tiM2Y3MDAyZWRmNzc3MTE4ZDZlN2JiYzhjNTliZjMyM30=
```

Base64 strings commonly contain letters, numbers, `+`, `/`, and `=` padding. It is an encoding scheme used to represent binary data as text.

### Decoding in a browser

Open the developer-tools console and use JavaScript's `atob` function:

```javascript
atob('ZmxhZ3tiM2Y3MDAyZWRmNzc3MTE4ZDZlN2JiYzhjNTliZjMyM30=')
```

### Decoding in a terminal

On Linux or macOS, run:

```bash
printf '%s' 'ZmxhZ3tiM2Y3MDAyZWRmNzc3MTE4ZDZlN2JiYzhjNTliZjMyM30=' | base64 --decode
```

Some versions of the command use `-d` instead of `--decode`:

```bash
printf '%s' 'ZmxhZ3tiM2Y3MDAyZWRmNzc3MTE4ZDZlN2JiYzhjNTliZjMyM30=' | base64 -d
```

Both approaches reveal the same flag.

### Flag

```text
[flag value intentionally omitted]
```

### What this teaches

Base64 is encoding, not encryption. It does not use a secret key, and anyone can reverse it. It is useful for data transport but must not be used to protect confidential information.

Production applications should use an appropriate authenticated-encryption algorithm when stored or transmitted data needs confidentiality.

---

## Flag 4: Recovering MD5 fragments

### Finding the record

Open **Legacy Lockbox**, or visit:

```text
/secret_four/
```

The page identifies the fingerprint algorithm as MD5 and gives three hashes in a preserved order:

```text
4ff89342bb46cea91a288c3bed86e1b2
90b4ec98fd26752541130daf5834c5c0
ddb3840e8e6e397805e1919cfcf98dab
```

The record tells us that each hash represents a separate plaintext fragment. We therefore need to recover each fragment and concatenate the results in order.

### Recovering the plaintext

MD5 is a one-way hash, so it is not technically “decrypted.” Instead, an attacker guesses possible inputs, hashes each guess, and compares the result with the target hash. Very short or predictable values are easy to recover using a word list, a cracking tool, or a hash lookup database.

Because this is a Christmas challenge and the expected answer uses the `flag{...}` format, likely fragments include the flag wrapper and themed words. You can verify guesses locally.

On Linux:

```bash
printf '%s' 'flag{' | md5sum
printf '%s' 'santas_' | md5sum
printf '%s' 'secret}' | md5sum
```

On macOS:

```bash
printf '%s' 'flag{' | md5
printf '%s' 'santas_' | md5
printf '%s' 'secret}' | md5
```

The matches are:

| MD5 hash | Recovered fragment |
|---|---|
| `4ff89342bb46cea91a288c3bed86e1b2` | opening wrapper |
| `90b4ec98fd26752541130daf5834c5c0` | themed middle fragment |
| `ddb3840e8e6e397805e1919cfcf98dab` | closing fragment |

Joining the recovered fragments without spaces produces the fourth flag.

### Flag

```text
[flag value intentionally omitted]
```

### What this teaches

Hashing is not encryption, and MD5 is a fast, obsolete algorithm. Although a hash cannot normally be reversed directly, attackers can quickly test huge numbers of guesses. Low-entropy or predictable values are particularly vulnerable.

Production password storage should use a deliberately slow password-hashing function such as Argon2id, bcrypt, or scrypt, together with a unique salt for every password.

---

## Flag 5: Removing repeated base64 layers

### Finding the record

Open **Nested Parcel**, or visit:

```text
/secret_five/
```

The record contains two important clues:

- The parcel was wrapped **exactly five times**.
- The wrapping material is **Base 64**.

The displayed value is:

```text
VmpJd2VFNUhSa2RpTTNCclVqTlNhRmxYZEV0amJGRjRWV3RrYUUxWGVGWlZiR2h2VkRGWmQxZHVUbGhYU0VKNVZHeFZlRk5HV25Sa1JuQnNZbGhPTkZaR1pIZFJhekZIWTBoU1ZHSlhlRkZXYTJSNlpERlNWVlJZWkZGVlZEQTU=
```

### Decoding one layer at a time

Decode the value as base64. The result still looks like base64 because another encoded layer remains. Repeat the same process until five layers have been removed.

You can do this in a shell loop:

```bash
value='VmpJd2VFNUhSa2RpTTNCclVqTlNhRmxYZEV0amJGRjRWV3RrYUUxWGVGWlZiR2h2VkRGWmQxZHVUbGhYU0VKNVZHeFZlRk5HV25Sa1JuQnNZbGhPTkZaR1pIZFJhekZIWTBoU1ZHSlhlRkZXYTJSNlpERlNWVlJZWkZGVlZEQTU='

for round in 1 2 3 4 5; do
    value=$(printf '%s' "$value" | base64 --decode)
    printf 'Layer %s: %s\n' "$round" "$value"
done
```

If your system does not support `--decode`, replace it with `-d`.

The fifth and final output is:

```text
[flag value intentionally omitted]
```

### Flag

```text
[flag value intentionally omitted]
```

### What this teaches

Applying a reversible encoding several times does not make it encryption. Repetition only adds inconvenience; every layer can still be removed without a key.

---

## Flag 6: Discovering an unlinked page

### Reviewing what we know

The home page links to these predictable paths:

```text
/secret_one/
/secret_two/
/secret_three/
/secret_four/
/secret_five/
```

However, the challenge introduction says there are **seven secrets**. A useful web-enumeration habit is to look for patterns in URLs and test reasonable adjacent values.

The obvious next path is:

```text
/secret_six/
```

Enter that path in the browser address bar, or request it from a terminal:

```bash
curl $TARGET/secret_six/
```

The page exists even though no link points to it. It displays the flag directly:

```text
[flag value intentionally omitted]
```

### Flag

```text
[flag value intentionally omitted]
```

### What this teaches

Removing a link does not make a page private. This issue is commonly described as **forced browsing** or reliance on security through obscurity. It resembles an insecure direct object reference (IDOR), although this challenge uses a predictable page name rather than a numeric object identifier.

Production applications must perform authentication and authorisation checks on every sensitive request. Access control must not depend on users being unaware of a URL.

---

## Flag 7: Inspecting a redirect response

### Following the route pattern

After finding `/secret_six/`, the challenge still has one missing flag. Continue the predictable naming pattern by requesting:

```text
/secret_seven/
```

Opening this path in a normal browser appears to return you immediately to the archive home page. That happens because the response contains an HTTP redirect:

```http
HTTP/1.1 302 Found
Location: /
```

Browsers follow redirects automatically, so the original response disappears before you have a chance to read it. A redirect response can still contain a body, however, and an HTTP client does not have to follow the `Location` header.

### Inspecting the original response

Use `curl` with the `-i` option to show both the response headers and body:

```bash
curl -i $TARGET/secret_seven/
```

Do not add `-L`: that option tells `curl` to follow the redirect, recreating the browser behaviour.

The response includes:

```http
HTTP/1.1 302 Found
Location: /
Content-Type: text/plain; charset=UTF-8

NORTH POLE ARCHIVE ROUTING NOTICE
This record has moved to the archive index.
Residual response content: flag{<player-specific MD5 hash>}
```

You can also omit `-i` if you only want the response body:

```bash
curl $TARGET/secret_seven/
```

### Deriving the player-specific flag

The final flag is generated from a fixed seed concatenated with the container's `CTFUSER` value:

```text
flag{md5("3ec4ccb3b9199aeee1919d6da401f10a" + CTFUSER)}
```

Every player can therefore receive a different flag. The response body already contains the completed value, so no manual calculation is required to solve the challenge.

### What this teaches

The `Location` header instructs a client to request another URL; it does not erase the original response body. Browsers usually hide that detail by following the redirect automatically, while lower-level HTTP tools let you inspect each response in the chain.

Production applications should not include sensitive data in redirect bodies or headers. Every response should be treated as observable by the client, even when ordinary browser navigation quickly replaces it.

---

## Completion summary

The seven values came respectively from an HTML comment, a runtime DOM node, base64 decoding, weak MD5 fragments, repeated base64 layers, an unlinked route, and the body of a redirect response. Final submitted values are intentionally not reproduced here.

## Final lessons

The challenge demonstrates a single theme across seven techniques: information is not protected merely because it is hidden, transformed, encoded, obfuscated, left unlinked, or placed in a redirect response.

When reviewing a real web application:

1. Inspect both the server response and the live DOM.
2. Treat client-side code and data as visible to the user.
3. Identify common encodings before assuming data is encrypted.
4. Do not rely on fast hashes to conceal predictable values.
5. Look for patterns in routes, parameters, and object identifiers.
6. Enforce access control on the server for every sensitive resource.
7. Inspect complete HTTP exchanges instead of relying only on the final page a browser displays.
