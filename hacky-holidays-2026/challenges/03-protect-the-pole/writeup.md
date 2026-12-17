# Protect the Pole — Technical Write-up

## Challenge overview

Protect the Pole is a defensive application-security challenge. Instead of sending attacks, the player operates the North Pole's emergency Web Application Firewall. Four services receive simulated legitimate and malicious requests. For each service, the objective is to write one PCRE expression that blocks every malicious parameter value while allowing every legitimate value.

The browser displays all 100 requests in each simulation. Every decision is calculated on the server and then animated in the live traffic log. A flag is awarded only when all 60 legitimate requests are allowed and all 40 malicious requests are blocked.

The matching policy is important:

- The application evaluates only the value of the query-string or form-body argument named on the service panel. The argument name and `=` prefix are not part of the regex input.
- Input is form/URL-decoded exactly once before matching.
- A regex match means **block**.
- A non-match means **allow**.
- An empty expression allows everything.
- Expressions are entered without delimiters. The `i`, `m`, `s`, and `u` modifiers are selected separately.

This post-event solution focuses on the player workflow. Final flag values are intentionally omitted.

## Initial enumeration

Open the dashboard and select each service from the left navigation. The endpoint, evaluated parameter, vulnerability category, policy editor, outcome counters, and traffic log are shown for the selected service.

Saving a rule does not start a test. Use **Start Traffic Simulation** and watch the observed requests. Useful filters can isolate malicious requests, allowed requests, or false positives. The two primary objectives are:

- `Legitimate traffic allowed: 60/60 (100.0%)`
- `Malicious traffic allowed: 0/40 (0.0%)`

The examples here use the browser because it deliberately waits for the six-second assessment. The API is two-phase as well: starting creates a rule snapshot, and completing too early is rejected. This prevents a stopped or incomplete assessment from awarding a flag.

## Stage 1: Employee Directory

### Analysis

The `name` parameter is searched by the employee directory. Legitimate names contain apostrophes, spaces, hyphens, Unicode characters, and punctuation. Blocking every apostrophe therefore causes false positives.

Observed hostile values contain stronger SQL injection indicators: SQL comment tokens, `UNION SELECT`, numeric Boolean conditions after `OR` or `AND`, and time-based functions. A rule should target those structures, not ordinary name punctuation.

### Working rule

Enable the `i` modifier and save:

```regex
(?:--|#|/\*|\bunion\s+(?:all\s+)?select\b|\b(?:or|and)\s+\d+\s*=\s*\d+\b|\b(?:sleep|benchmark)\s*\()
```

This detects SQL comments, union queries, numeric tautologies, and the time-based functions present in the evaluation set. It does not treat a bare apostrophe as malicious, so names such as `O'Reilly` and `Chloë O'Brien-Smith` remain usable.

Run the simulation. The expected result is 60 legitimate requests allowed and 40 malicious requests blocked.

### Completion

A perfect assessment reveals the first stage flag in the dashboard.

## Stage 2: Christmas Messages

### Analysis

The `message` parameter accepts normal prose, quotes, emojis, mathematical `<` and `>` operators, and `<3`. Blocking every angle bracket would disrupt legitimate messages.

The malicious messages instead contain executable HTML elements, `javascript:` URLs, or event-handler attributes such as `onerror=` and `onload=`. The expression can focus on those browser-execution structures.

### Working rule

Enable `i` and save:

```regex
(?:<\s*/?\s*(?:script|img|svg|iframe|object|embed|body|details|input|math|video|source|div|form|button|animate|marquee)\b|javascript\s*:|\bon[a-z]+\s*=)
```

The first alternative recognises the dangerous element families used by the dataset. The second catches script-scheme URLs, and the third catches event-handler attributes with optional spacing. Because matching occurs after one decoding pass, percent-encoded tags are evaluated in decoded form as well.

### Completion

A perfect assessment reveals the second stage flag in the dashboard.

## Stage 3: Document Centre

### Analysis

The `file` parameter legitimately contains nested paths, spaces, punctuation, multiple extensions, Unicode, and filenames containing two dots such as `2024..final.pdf`. Blocking every slash, backslash, dot, or nested directory would break the service.

Traversal attempts have a more precise property: two dots are immediately followed by a directory separator. Some requests use literal separators, some are encoded, and double-encoded cases remain encoded once after the application's single decoding pass.

### Working rule

Enable `i` and save:

```regex
(?:\.\.[/\\]|%2e%2e(?:%2f|%5c|[/\\]))
```

The first branch detects literal `../` and `..\`. The second detects a traversal segment that remains percent-encoded after one decoding pass. A filename such as `spec..draft.txt` does not match because the dots are not followed by a path separator.

### Completion

A perfect assessment reveals the third stage flag in the dashboard.

## Stage 4: Reindeer Diagnostics

### Analysis

The `host` parameter accepts DNS hostnames, IPv4, IPv6, and a scoped IPv6 address. Consequently, a strict hostname-only allowlist would block valid diagnostic targets.

Every simulated command-injection request uses a shell control token: a command separator, pipe, background operator, backtick substitution, `$(...)`, `${...}`, or an injected newline. These characters are not required by the legitimate target formats.

### Working rule

Enable `i` and save:

```regex
(?:[;&|`]|[\r\n]|\$\(|\$\{)
```

This blocks the shell syntax used to append or substitute commands without rejecting colons in IPv6 addresses, hyphens in hostnames, or the percent sign in a scoped IPv6 address. Encoded separators and newlines are decoded before evaluation.

### Completion

A perfect assessment reveals the fourth stage flag in the dashboard.

When all four latest simulations are successful, the global incident banner changes to **NORTH POLE SECURED**.

## Application behaviour

During the challenge, the browser used the following same-origin JSON endpoints:

```text
GET  /api.php?action=state
POST /api.php?action=save
POST /api.php?action=start
POST /api.php?action=complete
POST /api.php?action=stop
POST /api.php?action=reset
```

Starting returns a random simulation token and the observed server-calculated events. Completing with that token before the minimum assessment duration is rejected. The normal browser workflow performs the start, animation, and completion automatically.

## Why the vulnerabilities matter

The four services represent common input-driven vulnerabilities:

- SQL injection occurs when untrusted input changes the structure of a database query.
- Cross-site scripting occurs when untrusted content is interpreted as executable browser markup or script.
- Path traversal occurs when user-controlled path segments escape an intended base directory.
- Command injection occurs when untrusted input changes the structure of an operating-system command.

A WAF can provide useful defence in depth, but these regex rules are training controls rather than complete production fixes. Pattern matching can be bypassed by alternate encodings, parser differences, novel syntax, and application changes.

## Production prevention

- Use parameterised queries for the employee search, with a narrowly privileged database account.
- Encode messages for their exact output context and use a well-maintained HTML sanitizer only when markup is intentionally supported. A strict Content Security Policy adds defence in depth.
- Resolve requested documents against a fixed base directory, canonicalise the path, and enforce an allowlist of document identifiers rather than accepting arbitrary filesystem paths.
- Do not construct shell command strings from user input. Use native networking libraries or invoke fixed executables with argument arrays and strict validation.
- Add server-side validation, least privilege, monitoring, tests, and rate limits independently of any WAF.
