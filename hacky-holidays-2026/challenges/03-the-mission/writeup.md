# The Mission — Player Write-up

## Overview

The Mission is a six-stage investigation through Santa's public letter service and internal employee portal. The objective is to follow the exposed API surface, escalate from a newly created account to workshop administration, and finally suspend the rogue user Hex.

Final flag values are intentionally omitted. Each stage returns or displays its own flag when completed.

## 1. Public discovery files

The first two findings require no authentication. Reviewing `/robots.txt` reveals the first flag in a comment and points toward the employee area. The API documentation at `/api/docs` loads its OpenAPI document from `/api/swagger.json`; inspecting the document's metadata reveals the second flag and enumerates the routes used later.

Discovery files are not access-control mechanisms. Comments and vendor-extension fields in public specifications are visible to every client.

## 2. Registering with an employee role

The registration page submits a hidden `role` field with the value `believer`. The API rejects `santa_admin`, but it accepts the employee roles `elf` and `$up3r-3lf` directly from the request body.

Intercept the registration request and change the submitted role to `$up3r-3lf`. The resulting account can open Messages and the Naughty-or-Nice tool without any administrator activating it.

Roles must be assigned from trusted server-side policy. A public registration request should never be allowed to select an internal role.

## 3. Reading another user's message

`GET /api/messages` correctly lists only the current user's inbox, but `GET /api/messages/{id}` checks that the requester is an employee without verifying that the selected message belongs to them.

Enumerating message IDs reaches the private message titled **Your little secret**. That response contains the third flag and identifies Hex and ElfMass, including the UUID needed for the next stage.

This is an object-level authorisation failure. The detail query should include the current user as sender or recipient, not merely test whether any employee session exists.

## 4. Reading ElfMass's profile

The profile route accepts a user UUID. It requires a session but does not compare the requested UUID with the session owner or enforce a management permission.

Request ElfMass's UUID from the previous message through `/api/user/{uuid}`. The `notes` field contains the fourth flag.

Every object endpoint needs an explicit access decision. Authentication alone does not authorise access to another user's record.

## 5. Reaching Santa's account

The Naughty-or-Nice lookup interpolates its `name` value into a SQLite query. Although the connection is read-only and restricts dangerous operations, Boolean SQL injection can still extract data from readable tables.

Use true/false responses to recover the Santa administrator username and stored MD5 password value one character at a time. The hash is weak enough to recover using an offline dictionary attack. Signing in as the administrator displays the fifth flag and unlocks Workshop Orders.

Read-only database access limits damage but does not prevent disclosure. Prepared statements are required, and passwords should use a modern password-hashing function.

## 6. Suspending Hex through the invoice renderer

The final stage chains three behaviors: invoice generation makes a loopback request using the supplied order ID, the saved-letter endpoint constructs malformed JSON when a letter contains quotes, and Chromium renders the returned fields as HTML. The renderer's CSP blocks `fetch`, so the final state-changing request uses an auto-submitting HTML form.

### 6.1 Save a letter with injected order fields

Send a letter with a valid sender name and the following message. The payload closes the JSON string returned as `content`, adds the fields required by the invoice renderer, and places executable markup in `product`.

```json
{
  "from": "Tester",
  "message": "xxx\",\"id\":\"123\",\"recipient\":\"Adam\",\"address\":\"123 Fake Street\",\"product\":\"Co<form id='f' action='http://127.0.0.1/api/user/block' method='POST' enctype='text/plain'><input type='hidden' name='{\"username\":\"Hex\",\"ignore\":\"' value='\"}'></form><sscriptcript>document.getElementById('f').submit();</sscriptcript>al\",\"quantity\":\"10\",\"xxx\":\""
}
```

Submit this to `POST /api/letter/save` and retain the UUID returned in the `201 Created` response.

The leading `xxx` is harmless content before the JSON breakout. `\\\"` closes the raw `content` value, and the escaped property separators add `id`, `recipient`, `address`, `product`, and `quantity`. The trailing `xxx` property leaves the resulting JSON syntactically complete before the endpoint appends its ordinary `from` field.

The `<sscriptcript>` strings are deliberate: the letter filter removes the middle `script` substring in one pass, leaving an executable `<script>` element. The product field is inserted into invoice HTML without HTML escaping.

### 6.2 Use path traversal in the invoice order ID

Request the PDF endpoint with the saved letter UUID in the order ID:

```http
GET /api/order?id=../letter/LETTER_UUID
```

Replace `LETTER_UUID` with the value from the save response. The PDF handler appends that value to its fixed loopback URL for `/api/order-internal/{id}`. The `../` segment moves the internal request onto `/api/letter/{uuid}`. That endpoint returns the malformed JSON containing the injected order object, which the PDF handler accepts after checking the required invoice fields.

### 6.3 Let Chromium submit the form

The invoice page's CSP prevents the payload from using `fetch`. Instead, the injected form has `method="POST"` and `enctype="text/plain"`. A form with one hidden control serializes its name, an equals sign, and its value as the request body. Here, the name begins with a JSON object containing the required username and an extra property; the value closes that JSON object. The resulting body is valid JSON for the internal endpoint:

```json
{"username":"Hex","ignore":"="}
```

The script submits the form as soon as Chromium loads the generated invoice. No response-reading JavaScript is needed: the POST itself suspends Hex, invalidates Hex's sessions, and returns the final flag in its response. Inspect the form request in the browser's network panel to capture the response body.

The chain relies on the interaction between URL path normalization, manual JSON construction, HTML injection into an invoice field, and a browser form submission that satisfies the endpoint's JSON parser despite the CSP blocking `fetch`.

## Lessons

The chain combines information disclosure, mass assignment, IDOR, SQL injection, weak password storage, server-side request manipulation, and HTML injection. Most stages become possible because a boundary is assumed rather than enforced: hidden fields, employee sessions, loopback traffic, and headless browsers are not inherently trusted.