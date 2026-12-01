# Challenge Writeup

## Challenge Description
 
> After selling classified government documents to an APT group ([REDACTED]), one of the conspirators laundered
> their payout by purchasing a property near the landmark shown in the attached image. They operated several
> front businesses out of the building until intelligence agents eventually uncovered the location.
>
> Realizing their cover was blown, the suspect liquidated the property for a massive profit and fled the country. The
> only lead investigators have on the transaction is the year 1818. Geolocate the building, trace its historical property
> records, and calculate the exact profit the seller made.
>
> Compute the MD5 hash of the answer.
>
> Format: `flag{<md5_hash>}`

---

## Solution Walkthrough

### Step 1 - Identifying the Building from Visual Clues

The challenge image depicts the historic Belstaff building in Longton, Stoke-on-Trent. Key visual indicators in the frame include the visible Belstaff lettering, surrounding industrial architecture, and distinct street furniture. Conducting a reverse image search alongside a targeted query for `"Belstaff Longton"` uncovers the following historical details:

* Belstaff was established in **1924 in Longton, Stoke-on-Trent** by Eli Belovitch and his son-in-law Harry Grosberg (combining **Bel**ovitch + **Staff**ordshire).
* Its original factory was constructed in **1928 on Caroline Street, Longton**.

---

### Step 2 - Geolocating via Google Street View

Exploring the surrounding area on Google Maps Street View from multiple angles initially led to several dead ends. However, tracing a route outward from Caroline Street eventually brought the **Gladstone Pottery Museum** into view, matching the trajectory and nearby landmarks.

---

### Step 3 - Researching the Gladstone Pottery Museum

Investigating the historical background of the Gladstone Pottery Museum highlights its early ownership under William Ward:

* According to [Wikipedia](https://en.wikipedia.org/wiki/Gladstone_Pottery_Museum), Ward acquired the bankrupt Shelley pottery site in **1789** and later sold the property. While Wikipedia outlines the timeline of ownership changes, it omits the exact financial figures of the transactions.

---

### Step 4 - Uncovering Historical Transaction Figures

Broadening our OSINT research across local archival resources led to [The Potteries](https://www.thepotteries.org/potteries/gladstone.htm), which documents the exact sale amounts:

* **1789:** William Ward purchased the bankrupt Shelley pottery site for **£900**.
* **1818:** Ward sold the pot bank to John Hendley Sheridan for **£1,222**.

---

### Step 5 - Calculating Profit & Generating the Flag

The challenge requires calculating the net profit William Ward made from the property sale:

```text
Profit = Selling Price - Buying Price
Profit = £1,222 - £900
Profit = £322
```

Computing the MD5 hash of the resulting value (`322`):

```bash
$ echo -n 322 | md5sum
```

---

## Tools Required

| Tool | Purpose | Notes |
| --- | --- | --- |
| **Reverse Image Search** | Landmark identification | Google Lens / Yandex Images |
| **Google Maps (Street View)** | Spatial geolocation | Tracing routes around Caroline Street |
| **Web Browser** | Historical OSINT research | Consulting Wikipedia and local archive records |
| **`md5sum`** | Cryptographic hashing | Computing the final MD5 flag value |

---