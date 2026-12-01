# BS-OP Writeup

## Scenario

OiQ once said: *"If you can HACK a Virtual Poltergeist Nodes like they did, maybe you can understand them better than anyone else."*

---

## Questions & Answers

---

### Q1: What is the exact V3 address of the data leak site found in the ransom note?

**Answer:** `hxxp://weg7sdx54bevnvulapqu6bpzwztryeflq3s23tegbmnhkbpqz637f2yd.onion`

**Solution:**
- **Search Strategy:** Targeted search for "BlackSuit ransomware leak site onion URL" and "BlackSuit ransom note TOR link."
- **Artifact Extraction:** Analyzed technical reports from Unit 42 and Red Piranha (published late 2024) containing the full, unredacted ransom note text.
- **Verification:** The V3 onion address `weg7sdx54bevnvulapqu6bpzwztryeflq3s23tegbmnhkbpqz637f2yd` appears consistently across multiple independent threat intelligence reports as the primary negotiation and leak portal. The URL structure typically includes a `/?id=[32-char-ID]` parameter for victim-specific chats.

**Source:** Threat Assessment: Ignoble Scorpius, Distributors of BlackSuit Ransomware | Red Piranha

---

### Q2: When browsing the actor-controlled leak site URL, what are the full unique query tokens used to reference specific records in the README file in the internal ~/Documents folder?

**Answer:** `14f6e66efcbcc6ef30286fa5c5be1697`

**Solution:**
- **Search Strategy:** Targeted search for "BlackSuit ransomware leak site full onion URL artifacts and examples."
- **Artifact Extraction:** Analyzed technical reports from BreachLock covering the Ransomware Attack on CDK Global, which contained the ransom note text with the token ID.
- **Verification:** The specific V3 onion address appears consistently across multiple independent reports and leak portal with `LINK.ONION/?id=14f6e66efcbcc6ef30286fa5c5be1697`.

**Source:** Ransomware Attack on CDK Global Cripples US Automotive Dealerships – BreachLock | BlackSuit: A Hybrid Approach with Data Exfiltration and Encryption

---

### Q3: Identify the single API gateway on AWS used to tunnel Cobalt Strike traffic in the July campaign. What is the full FQDN?

**Answer:** `provincial-gaiters-gw.aws-use1.cloud-ara.tyk.io`

**Solution:**
- **Search Strategy:** Targeted search for "Malicious URLs associated with BlackSuit Ransomware and IOCs as of July."
- **Artifact Extraction:** Analyzed technical reports from cisa.gov containing the table of Malicious URLs associated with BlackSuit Ransomware.
- **Verification:** Confirmed the specific full FQDN among the malicious URLs listed under "URL associated to Cobalt Strike C2."

**Source:** #StopRansomware: BlackSuit (Royal) Ransomware – CISA

---

### Q4: What is the specific HASH of the text file dropped by the malware that serves as the "Ransomware note"?

**Answer:** `1743494f803bbcbd11150a4a8b7a2c5faba1223da607f67d24b18ca2d95d5ba3`

**Solution:**
- **Search Strategy:** Targeted search for "BlackSuit ransomware note and Hash Value." Also discoverable by investigating tables in the CISA advisory (Table 17: BlackSuit Ransomware Note and Hash Value).
- **Verification:** Confirmed the specific hash for `readme.BlackSuit.txt` labeled as "Ransomware note."

**Source:** #StopRansomware: BlackSuit (Royal) Ransomware – CISA

---

### Q5: To maintain persistence, the group frequently leverages a malware delivery framework. What is the name of this loader?

**Answer:** `GootLoader`

**Solution:**
- **Search Strategy:** Targeted search for "Persistence techniques used by BlackSuite operators for Malware delivery."
- **Artifact Extraction:** Analyzed technical reports from Unit 42 and cisa.gov, checking the BlackSuit Ransomware Associated Files and Hash Values Table.
- **Verification:** Confirmed GootLoader as the loader used via SEO poisoning (T1608.006) for initial access.

**Source:** Threat Assessment: Ignoble Scorpius, Distributors of BlackSuit Ransomware | #StopRansomware: Blacksuit (Royal) Ransomware – CISA

---

### Q6: Which MITRE ATT&CK technique and sub-ID did they utilize to stage the initial capability for their malware delivery framework (Technique NAME-sub-ID)?

**Answer:** `SEO Poisoning-T1608.006`

**Solution:**
- **Search Strategy:** Targeted search for "Mitre techniques used in BlackSuite for Malware delivery." The MITRE ATT&CK technique and sub-ID are visible in the Unit 42 initial access section.
- **Artifact Extraction:** Analyzed technical reports from Unit 42.
- **Verification:** Confirmed the specific MITRE ATT&CK technique and sub-ID.

**Source:** Threat Assessment: Ignoble Scorpius, Distributors of BlackSuit Ransomware

---

### Q7: The Unit 42 tracks this specific cluster of operators under which unique constellation-themed adversary name?

**Answer:** `Ignoble Scorpius`

**Solution:**
- **Search Strategy:** Targeted search for "What Unit 42 tracks the group behind BlackSuit."
- **Artifact Extraction:** Analyzed technical reports from Unit 42.
- **Verification:** Confirmed the exact name from the Unit 42 threat assessment page.

**Source:** Threat Assessment: Ignoble Scorpius, Distributors of BlackSuit Ransomware

---

### Q8: Following the 2025 Operation, intelligence indicates the group's core members have already begun migrating to a new, emerging ransomware brand. What is the name of this 2025 successor brand?

**Answer:** `Chaos`

**Solution:**
- **Search:** "BlackSuit ransomware rebrand 2025" or "BlackSuit successor after takedown."
- **Intel:** Reports from RedSense and Cisco Talos indicate members moving to **Chaos** (and utilizing INC Ransomware setups) as the post-BlackSuit identity. Chaos RaaS emerged in February 2025.

**Source:** Chaos RaaS Emerges After BlackSuit Takedown, Demanding $300K from U.S. Victims

---

### Q9: In July, a global law enforcement action and Europol disrupted the group's specific infrastructure. What was the official operational codename for this takedown?

**Answer:** `Operation Checkmate`

**Solution:**
- **Search:** "BlackSuit ransomware law enforcement takedown July operational codename."
- **Identify:** Press releases from the DOJ and CyberScoop explicitly name the action "Operation Checkmate." The FBI, Secret Service, Europol and cyber authorities from the UK, Germany, France, Ireland, Ukraine, Lithuania and Romania-based Bitdefender were also involved.

**Source:** Details emerge on BlackSuit ransomware takedown – CyberScoop

---

### Q10: In the 2024 incident, forensics teams recovered a specific malicious service executable located at `\ADMIN*\*******.exe`. What is the name of the ransomware operation responsible for this specific attack?

**Answer:** `BlackSuite`

**Solution:**
- **Search Strategy:** Used three hints: "Ransomware group," "The Incident was in 2024," and "`\ADMIN*\` Windows environment" affected. The recovered service was `\ADMIN3\61185c1.exe`.
- **Artifact Extraction:** Analyzed technical reports.
- **Verification:** Confirmed the exact name.

**Source:** BlackSuit Ransomware Group: What Have Changed After Royal Ransomware

---

### Q11: Code comparison analysis of the encryptor identified in Task 10 shows a 98% similarity in function blocks to a notorious, now-defunct ransomware operation. This group is confirmed to be a direct rebrand of which former operation?

**Answer:** `Royal`

**Solution:**
- **Search:** "BlackSuit ransomware rebrand" or "BlackSuit code similarity."
- **Reasoning:** CISA and FBI advisories explicitly state that BlackSuit is the evolution of the Royal ransomware group (who themselves were a splinter of Conti Team 1). The encryption mechanisms are nearly identical. Linux variants of Royal and BlackSuit share 98% similarity in functions, 99.5% in blocks, and 98.9% in jumps based on BinDiff.

**Source:** #StopRansomware: Blacksuit (Royal) Ransomware – CISA

---

### Q12: In one of the related breaches, the group used an exfiltration tool to evade detection, renaming this binary to mimic a legitimate executable. What specific filename was the malicious binary renamed to?

**Answer:** `vmware.exe`

**Solution:**
- **Search:** "BlackSuit ransomware Rclone renamed filename."
- **Refine:** Reports detailing the CDK Global or 2024 campaign file paths.
- **Result:** Cybereason and other DFIR reports identify `rclone.exe` being renamed to `vmware.exe` (SHA256: `0112e3b2...`) to blend in with virtualized environments.

**Source:** BlackSuit: A Hybrid Approach with Data Exfiltration and Encryption – Cybereason

---

### Q13: Before encryption, the threat actor exfiltrated +40TB of sensitive data using a legitimate command-line cloud storage management tool to sync local directories to a remote Mega.nz cloud bucket. What is the name of this tool?

**Answer:** `Rclone`

**Solution:**
- **Search:** "BlackSuit ransomware data exfiltration tool for Cloud."
- **Result:** Unit 42 reports identify Rclone as the standard tool for this group for Cloud Storage Exfiltration (MITRE T1567.002 – Exfiltration Over Web Service: Exfiltration to Cloud Storage).

**Source:** Threat Assessment: Ignoble Scorpius, Distributors of BlackSuit Ransomware

---

### Q14: To hide the exfiltration tool from simple process monitoring, the actor renamed the binary. What is the SHA256 hash of this renamed binary found in the incident?

**Answer:** `0112e3b20872760dda5f658f6b546c85f126e803e27f0577b294f335ffa5a298`

**Solution:**
- **Refine:** Reports detailing the incident, especially Cybereason.
- **Result:** Cybereason reports identify `rclone.exe` disguised as `vmware.exe` and used for data exfiltration in the incident.

**Source:** BlackSuit: A Hybrid Approach with Data Exfiltration and Encryption – Cybereason

---

### Q15: During forensic analysis of compromised virtualization servers, responders recovered a 64-bit ELF binary responsible for encrypting .vmdk disk files. What is the SHA256 hash of this specific ESXi encryptor recovered from the campaign?

**Answer:** `1c849adcccad4643303297fb66bfe81c5536be39a87601d67664af1d14e02b9e`

**Solution:**
- **Refine:** Reports detailing the incident, especially BreachLock and Trend Micro.
- **Result:** BreachLock reports confirm the Linux variant of BlackSuit ransomware is a 64-bit ELF executable compiled with GCC. Confirmed via VirusTotal analysis (43/64 vendors flagged, 2.46 MB, tagged as `elf`, `detect-debug-environment`, `64bits`).

**Source:** Ransomware Attack on CDK Global Cripples US Automotive Dealerships – BreachLock | VirusTotal

---

### Q16: Before establishing the sophisticated brand, this adversary operated under a simpler initial name (often classified as just a loader) which marked their evolution. What was this specific operation name?

**Answer:** `Zeon`

**Solution:**
- **Refine:** Reports detailing the incident, especially CyberScoop and BitDefender.
- **Result:** BlackSuit emerged from the Conti ransomware group after a major leak of Conti's internal messages led to a breakup in 2022. Members rebranded into three subgroups: **Zeon**, Black Basta, and Quantum — which quickly rebranded to Royal before rebranding again to BlackSuit in 2024.

**Source:** Details emerge on BlackSuit ransomware takedown – CyberScoop | CISA, FBI Issue Updated Warning Confirming Royal Ransomware Has Rebranded as BlackSuit

---

### Q17: Which tool did the operators rely on for conducting network share enumeration during their intrusions?

**Answer:** `SharpShares`

**Solution:**
- **Refine:** Reports detailing the incident, especially CISA and BitDefender.
- **Result:** CISA and BitDefender reports confirm that SharpShares (alongside SoftPerfect NetWorx) is the tool operators rely on for conducting network share enumeration. (Updated August 7, 2024.)

**Source:** #StopRansomware: Blacksuit (Royal) Ransomware – CISA

---

### Q18: Actors use "Intermittent Encryption" to speed up the process. What API does it use to enumerate files on Windows (Fn1() / Fn2() / ..)?

**Answer:** `FindFirstFileW() / FindNextFileW()`

**Solution:**
- **Refine:** Reports detailing the CDK Global incident, especially hhs.gov and BreachLock.
- **Result:** HHS and BreachLock reports confirm that once the ransomware infects a system, it uses `FindFirstFileW()` and `FindNextFileW()` API functions to enumerate files and directories, then initiates the encryption process using AES (OpenSSL's AES) with intermittent encryption techniques.

**Source:** BlackSuit Ransomware Analyst Note TLPCLEAR (HHS) | Ransomware Attack on CDK Global Cripples US Automotive Dealerships – BreachLock

---

### Q19: Which MITRE ATT&CK technique accounts for the actor renaming the malicious binary to `vmware.dll` or `b.exe` to hide it?

**Answer:** `T1036.005`

**Solution:**
- **Search:** MITRE ATT&CK technique for renaming binaries for evasion.
- **Result:** **Masquerading: Match Legitimate Resource Name or Location** (T1036.005). Adversaries match or approximate the name or location of legitimate files, Registry keys, or other resources when naming/placing them, done for the sake of evading defenses and observation.

**Source:** Masquerading: Match Legitimate Resource Name or Location, Sub-technique T1036.005 – Enterprise | MITRE ATT&CK®

---

### Q20: Which IP address was used by the actors to download payloads like `vm.dll` during their 2024 campaigns?

**Answer:** `184.174.96.71`

**Solution:**
- **Refine:** Reports detailing the incident, especially Cybereason.
- **Result:** Cybereason report confirms that `184.174.96.71` is the main IP address used by the actors to download `vm.dll` and `vm80.dll` payloads via PowerShell (`invoke-webrequest http://184.174.96[.]71:8002/download/file.ext`). These were identified as Cobalt Strike Beacon through file hash reputation.

**Source:** BlackSuit: A Hybrid Approach with Data Exfiltration and Encryption – Cybereason

---
