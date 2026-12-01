# Challenge Writeup

## Challenge Description

> Northwind Analytics suffered a data breach: a confidential FY25 budget document left the
> share drive. Recovered artifacts include leaked documents, chat exports, a 
> deployment repository, and access logs.
>
> Identify who leaked the document, their employee ID, current department, and the share they accessed.
>
> Compute the MD5 hash of the answer in the format {employeeID}_{Department}_{SHARE-NAME-ACTION}.
>
> Submit your answer as: flag{<md5_hash>}

---

## Solution Walkthrough

### Step 1 — Analyzing Leaked Document Metadata

The primary investigation artifact is `leaks/FY25_budget_review.pdf`. Executing `exiftool` allows us to extract hidden metadata fields from the document:

```bash
$ exiftool leaks/FY25_budget_review.pdf
Author                          : Priya Raman
Last Modified By                : t.vlk

```

An immediate anomaly surfaces: while the document was originally created by **Priya Raman** (Finance), it was last edited by user handle `t.vlk`. This mismatch points to potential unauthorized access or modification.

---

### Step 2 — Mapping Corporate Handles to Real Identities

Next, we must map the corporate username `t.vlk` to a specific individual. The `slack_export/users.json` file links Slack IDs, real names, and corporate email addresses. Querying the file with `jq`:

```bash
$ jq -r 'to_entries[] | select(.value.profile.email == "tomas.vlk@northwind.com") | "\(.key) -> \(.value.name) -> \(.value.real_name) (\(.value.profile.email))"' \
  slack_export/users.json
U0TVLK -> tomas -> Tomas Vlk (tomas.vlk@northwind.com)

```

**Result:** Handle `t.vlk` maps to **Tomas Vlk** (Slack handle `@tomas`, email `tomas.vlk@northwind.com`).

---

### Step 3 — Tracking Internal Department Transfers

Searching through the Slack export archives reveals announcements regarding department changes:

```bash
$ jq -rs 'add[] | select(.text // "" | contains("move")) | .text' \
  slack_export/northwind-general/*.json
"Congrats <@U0TVLK> on the move to Infra! Big loss for finance ops :tada:"

```
The message timestamp evaluates to **March 5, 2025** (`1741215240`), marking the official date Tomas transitioned from **Finance** to **Infrastructure**.

---

### Step 4 — Identifying Unauthorized Access Activity

The system log `misc/access_log.csv` records file system transactions. Filtering for accesses made by `t.vlk` to **FINANCE** shares following the January 20 transfer date:

```bash
$ grep ",t.vlk,F" misc/access_log.csv
2025-03-10T09:41:07Z,t.vlk,FINANCE-SHARE/fy25_budget_review.pdf,READ,203.0.113.77
2025-03-10T09:41:44Z,t.vlk,FINANCE-SHARE/fy25_budget_review.pdf,DOWNLOAD,203.0.113.77

```

**Key Finding:** Tomas retained active permissions to **FINANCE-SHARE** **5 days after moving to Infra**, downloading the leak artifact on **March 10, 2025**.

---

### Step 5 — Git Repository Forensics

Examining the `repo/northwind-deploy` repository's Git history helps uncover residual commit data. Running a check for unreferenced ("dangling") objects retrieves orphaned repository content:

```bash
$ cd repo/northwind-deploy && git fsck --no-reflogs
dangling blob af3b9c4f...
$ git cat-file -p af3b9c4f...
TODO (self):
- hand over finance dashboards to priya

- ASK IT AGAIN about legacy finance grants - FINANCE-SHARE access never revoked

- grabbed fy25 budget for reference, need it for infra cost projections

```

This orphaned blob confirms that the user was fully aware of their unrevoked access rights to the Finance share.

---

### Step 6 — Extracting Employee ID from Onboarding Data

Employee records are stored in `misc/onboarding_checklist.docx`. Because `.docx` files are structured ZIP archives, we can directly parse the internal XML content:

```bash
$ unzip -p misc/onboarding_checklist.docx word/document.xml | grep -o "NW-1077" | head -1
NW-1077

```

Cross-referencing the ID against the internal roster links **NW-1077** directly to **Tomas Vlk** within the **Infra** department.

---

### Step 7 — Generating the Final Flag

Compiling our investigative findings into the target input format:

| Parameter | Value |
| --- | --- |
| **Employee ID** | `NW-1077` |
| **Department** | `Infra` |
| **Share + Action** | `FINANCE-SHARE-READ` |

Concatenating the values and generating the MD5 checksum:

```bash
$ echo -n "NW-1077_Infra_FINANCE-SHARE-READ" | md5sum

```

---

## Tools Required

| Tool | Purpose | Notes |
| --- | --- | --- |
| **`exiftool`** | Extracting file metadata | Inspects metadata fields like `/LastModifiedBy` |
| **`jq`** | JSON parsing | Querying Slack export logs |
| **`grep`** | Text filtering | Searching through CSV logs and XML nodes |
| **`git fsck`** | Git object forensics | Recovering unreferenced/dangling blobs |
| **`unzip`** | Archive extraction | Parsing internal DOCX XML structures (`word/document.xml`) |
| **`md5sum`** | Cryptographic hashing | Computing the final flag MD5 hash |
| **`qpdf`** | Structural PDF analysis | *(Optional)* Validating incremental PDF updates |

---