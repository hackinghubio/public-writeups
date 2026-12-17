# Kringle Corp — Player Write-up

## Overview

Kringle is a multi-application gift-logistics platform spread across the `letters`, `workshop`, `notes`, `jingle`, `api`, `docs`, and identity subdomains. The five findings are independent examples of a recurring security problem: one component validates a different representation or property from the one another component ultimately trusts.

Final flag values are intentionally omitted from this published solution. Each successful technique described below exposes its corresponding flag in the application response or protected content.

## 1. Letter API path-normalisation bypass

The families application only displays letters belonging to the signed-in household. Its API applies object-level access control by extracting a numeric letter ID from the request path before routing the request.

Comparing ordinary and encoded paths reveals that the authorisation middleware and final route do not normalise the path identically. Inserting an encoded space before another household's ID prevents the access-control pattern from recognising the protected object, while downstream routing trims or normalises the segment and still loads that letter.

The practical workflow is:

1. Create a family account and inspect the normal letter-detail API request.
2. Change the numeric ID to another nearby value and confirm the normal request is denied.
3. Repeat the request with `%20` placed immediately before the ID.
4. Read the newly accessible letter; its body contains the first flag.

The fix is to canonicalise the path once before both routing and authorisation, then perform the ownership check on the resolved object rather than on a regular-expression interpretation of the raw URL.

## 2. Notes move resets ownership

The Notes application exposes shared pages, page moves, and version history. A page shared with the on-call wrapping account can be moved into that account's personal space.

Moving the shared runbook changes its root and resets its sharing metadata. The mover becomes the effective owner, which grants access to page history that was not available while the page remained in the original team space. Opening version 1 of the moved runbook reveals the second flag.

Moving content must preserve its security label or re-evaluate the operation against the source and destination policies. A convenience operation should never silently turn read access into ownership.

## 3. Role-token suffix confusion

Workshop functionality uses short-lived role tokens. The token endpoint checks whether the caller's role name ends with the requested role instead of testing exact equality or an explicit role hierarchy.

The supplied dispatch account has the role `sleigh-ops`. Requesting a token for `ops` succeeds because `sleigh-ops` ends with that string. Using the incorrectly issued token unlocks an operations-only response containing the third flag.

Authorisation identifiers must be compared exactly. If roles inherit permissions, that relationship should be represented by a server-side policy table rather than string matching.

## 4. Stored mention-link XSS

Notes comments are stored as structured blocks. Text is handled safely, but a mention block includes a client-controlled `href`. The application later renders that URL into a clickable mention, and the automated staff reviewer follows unread mentions while authenticated.

A crafted comment can therefore create a mention whose link executes script in the staff origin. The script requests the reviewer's private page and relays its contents to a location the player can read. After the reviewer processes the notification, the relayed content contains the fourth flag.

The server should construct mention destinations from the referenced user ID. Client-provided schemes and origins must never be trusted, and a restrictive Content Security Policy should provide defence in depth.

## 5. Jingle import path mismatch

The Jingle assistant exposes an MCP import tool with two related arguments:

- `file_name`, which is required to end in `.csv` and cannot contain traversal characters;
- `file_path`, which tells the worker what to open.

Validation is applied to `file_name`, but the worker reads from `file_path`. Supplying a harmless CSV name alongside a path such as `/proc/self/environ` causes the worker to preview a different file from the one that was validated. The returned environment data includes the fifth flag.

The safe design is to derive the opened path exclusively from the validated identifier, resolve it beneath a fixed import directory, and verify the canonical result remains inside that directory.

## Lessons

Across all five findings, security checks and execution disagree about the object being handled: raw path versus normalised path, shared page versus moved page, full role versus suffix, user identity versus supplied link, and displayed filename versus opened path. Keeping validation and use bound to one canonical representation prevents this entire class of bug.
