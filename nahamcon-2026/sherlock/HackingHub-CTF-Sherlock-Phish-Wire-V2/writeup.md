# Tasks

Answer format is part of the question. Times stay in UTC.

1. Domain of the invoice sender's address (the addr-spec, not the display name).
2. Full Reply-To address on that invoice message.
3. Public IP that delivered the invoice to the company mail gateway.
4. SHA256 of the invoice attachment, hex, lowercase.
5. Username that requested the invoice URL (the proxy `user` field, not an email address).
6. UTC time of that request. `YYYY-MM-DD HH:MM:SS`.
7. Workstation name that made the request.
8. Name of the inbox rule created afterward.
9. Client IP recorded on the inbox-rule event.
10. Amount of the wire whose reference is the invoice number. Two decimal places, no currency symbol.
11. Last four digits of that wire's beneficiary account.
12. Username that released the wire.
13. Whole minutes from the invoice-URL request to the wire release, rounded down.
14. Account number in an earlier generation of the invoice PDF. Not the account a PDF reader displays.
15. Full URL that was removed from the browser history database.
16. Session cookie value on the HTTP request for the invoice page. The value only.
17. Beneficiary name that was deleted from the remittance document.
18. Street line inside the TNEF attachment, without the leading label.
19. Volume serial number in the shortcut to the downloaded invoice. Eight uppercase hex digits, no dash.
20. UTC time in the recycle-bin record for the deleted draft. `YYYY-MM-DD HH:MM:SS`.
21. Original full path stored in that recycle-bin record.

