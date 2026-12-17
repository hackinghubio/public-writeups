# Santa's Spell Checker — Write-up

## Challenge overview

Santa's Spell Checker is a PHP and SQLite gift-tag application. Elves register before composing a message, and the application combines each message with the account's display name. A Bash script rejects unfestive message wording or returns the complete approved line for display on a printable tag.

The supplied `santas-spell-checker-source.zip` archive contains the PHP, templates, database schema and checker script needed to trace profile data into the shell command.

## Initial enumeration

Players began by inspecting the application's public files. The standard crawler policy was available at:

```text
/robots.txt
```

It contains:

```text
User-agent: *
Disallow: /flag.txt
```

Requesting `/flag.txt` directly returns HTTP 403 because the web server's `.htaccess` file denies access to that filename.

Register an account, for example:

- Username: `holly`
- Display name: `Holly Bell`
- Password: `christmas123`

After signing in, create a normal tag with the message `Merry Christmas`. The checker returns `Merry Christmas from Holly Bell`, and that complete line is displayed on the printable tag. A message such as `The grinch stole Christmas` is rejected.

## Reviewing the supplied source

Extract the provided archive and search for display-name validation and process execution:

```bash
unzip santas-spell-checker-source.zip -d spell-checker-source
grep -R "displayName\|system(" spell-checker-source
```

Registration uses this expression in `src/Validator.php`:

```php
return preg_match('/\\A[a-zA-Z0-9 .*\\-_]+\\z/D', $displayName) === 1;
```

The profile editor uses a subtly different expression:

```php
return preg_match('/\\A[a-zA-z0-9 .*\\-_]+\\z/D', $displayName) === 1;
```

The asterisk is intentionally accepted as a decorative “snowflake.” More importantly, ASCII places several punctuation characters between uppercase `Z` and lowercase `a`. The mistaken `A-z` range therefore includes `[`, `\\`, `]`, `^`, `_` and the backtick character. Registration rejects backticks, but the profile editor accepts them.

Both account forms perform a separate, case-insensitive PHP substring check:

```php
return stripos($displayName, 'flag') !== false;
```

This prevents an elf from putting the literal word `flag` in a display name, but it does not prevent a wildcard such as `fla*` from being interpreted later by a shell.

`src/CheckerService.php` concatenates the stored display name into a command:

```php
$command = $this->checkerPath . ' "' . $message . ' from ' . $displayName . '"';
system($command, $exitCode);
```

The service changes its working directory to `/var/www/html/public` before calling `system()`. This is the deployed Apache document root, and the container makes it writable by the PHP/Apache service account.

The Bash utility checks the complete rendered line for banned words. If the line is acceptable, it prints the full argument rather than a Boolean:

```sh
if printf '%s\n' "$message" | grep -Eiq '(grinch|hex|flag|humbug|...)'; then
    printf 'false\n'
    exit 1
fi

printf '%s\n' "$message"
```

Shell command substitution occurs before the Bash script receives its argument. The output of an injected backtick command is consequently embedded in the line that the checker scans and, if accepted, returns.

## Exploitation

While logged in, open **Elf Profile** and change the display name to:

```text
`cp fla*.txt xmas.txt`
```

Every character is accepted by the profile validator: the flawed `A-z` range permits both backticks, `*` is explicitly allowed as a festive snowflake, and the input does not contain the blocked literal substring `flag`.

Next, open **Create Gift Tag** and submit an allowed message:

```text
Merry Christmas
```

The shell evaluates a command equivalent to:

```bash
/var/lib/christmas-checker.sh "Merry Christmas from `cp fla*.txt xmas.txt`"
```

Because the process is running from the writable web root, `fla*.txt` expands to `flag.txt`. The `cp` command copies the protected file to `xmas.txt`, a filename that is not covered by the Apache deny rule. A successful `cp` command produces no standard output, so the expanded checker line contains no banned word and the gift tag is approved.

The renamed file could then be requested directly from the application:

```text
/xmas.txt
```

The response contains the challenge flag, whose literal value is intentionally omitted:

```bash
[flag value intentionally omitted]
```

## Why the vulnerability exists

Four behaviours combine:

1. The profile editor's `A-z` range is broader than intended and permits backticks.
2. Asterisks are explicitly accepted in display names.
3. The display name is concatenated into a string interpreted by a shell, where backticks trigger command substitution and `*` triggers filename expansion inside the injected command.
4. The service can write to Apache's document root, allowing command execution to create a new publicly readable file.

The message's strict character allow-list cannot protect another attacker-controlled value that follows a different validation path. The secondary literal-word check does not account for shell wildcard expansion, and double quotes do not disable backtick command substitution.

## Production prevention

Production code should perform this word check directly in PHP. If an external process is unavoidable, pass arguments without a shell through an appropriate process API and avoid interpreting user data as command syntax. Every code path that stores a display name should share one tested validator. The web root should not be writable by the application process, and sensitive files should be kept outside it and beyond the service account's read permissions; an HTTP deny rule is not a substitute for operating-system isolation.
