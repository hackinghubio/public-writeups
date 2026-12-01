# Tasks

1. SMTP address of the sender of the commissioning message.
2. Target of the `current` symlink on the commissioning disc.
3. Drive serial number recorded in `Recipe.lnk`, eight uppercase hexadecimal digits.
4. Tunis line-cell identifier stored in `line-setup.msi`.
5. Serial number of the Authenticode certificate on `gd-cellhost.dll`, lowercase hexadecimal, no separators.
6. Mark recovered by following `decode_mark` in `gd-cellhost.dll`.
7. Recipe identifier in the deleted `recipe.txt` on the workstation volume.
8. CLSID of the in-process server whose default value ends in `gd-cellhost.dll`, including braces.
9. UTC of the last run recorded for `GD-CELLHOST.EXE`, `YYYY-MM-DD HH:MM:SS`.
10. UTC last-modified time recorded for `gd-cellhost.exe` in the application compatibility cache, `YYYY-MM-DD HH:MM:SS`.
11. Service principal of the Kerberos ticket issued to `r.cherif`, realm included.
12. Password of the `line-controller` entry. The database opens with the mark from `gd-cellhost.dll`.
13. Recipe channel configured inside the line-controller firmware filesystem.
14. DNS name in the subject alternative name of the certificate stored in that firmware.
15. Original filename stored in the OLE package embedded in the work order.
16. Camera serial number on the line photograph.
17. Job tag stored in `sealed.zip`. Its password is the camera body serial.
18. GNU build id of the ELF in `sealed.zip`, lowercase hexadecimal.






#	Question	Answer
1
SMTP address of the sender of the commissioning message
commissioning@atlas-optique.tn
2
Target of the current symlink on the commissioning disc
line-setup.msi
3
Drive serial number recorded in Recipe.lnk
A4C21E08
4
Tunis line-cell identifier stored in line-setup.msi
TUN-B2-CELL-4
5
Serial number of the Authenticode certificate on gd-cellhost.dll
5519c0de
6
Mark recovered by following decode_mark in gd-cellhost.dll
berg-lac-5519-ok
7
Recipe identifier in the deleted recipe.txt
RCP-5519-ORION
8
CLSID of the in-process server whose default value ends in gd-cellhost.dll
{8F3A1C27-5519-4B6E-A1D0-77C0E19B4408}
9
UTC of the last run recorded for GD-CELLHOST.EXE
2026-05-19 04:12:44
10
UTC last-modified time for gd-cellhost.exe in the application compatibility cache
2026-05-18 21:06:33
11
Service principal of the Kerberos ticket issued to r.cherif
cifs/GD-TUN-FS02.goedo.tn@GOEDO.TN
12
Password of the line-controller entry
hv-4f91-tunis
13
Recipe channel configured inside the line-controller firmware
CH-ORION-17
14
DNS name in the subject alternative name of the certificate in that firmware
cell-sync.tunis.goedo-ind.tn
15
Original filename stored in the OLE package embedded in the work order
RecipePush.dat
16
Camera serial number on the line photograph
TN4K-8815C
17
Job tag stored in sealed.zip
JOB-TUN-7741
18
GNU build id of the ELF in sealed.zip
a9d8c3523286a048600b68a4ef98b305a9f2c178