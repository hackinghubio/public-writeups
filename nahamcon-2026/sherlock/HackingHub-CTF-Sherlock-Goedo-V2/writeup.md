# Tasks

1. Hostname of the workstation that retrieved the viewer installer.
2. FQDN of the server that delivered that installer.
3. SHA-256 of the installer bytes on the wire, lowercase hex.
4. UTC compile time of that installer, `YYYY-MM-DD HH:MM:SS`.
5. Campaign token carried in the installer.
6. Subject common name on the code signature of the staged service binary.
7. JA4 fingerprint of the TLS client that posts to the external telemetry host.
8. Implant identifier presented by that client.
9. Interval, in whole seconds, between those telemetry posts.
10. Account name that requested a Kerberos TGT from that workstation.
11. UNC path of the share that workstation connected to.
12. Distinguished name of the directory object that workstation searched for.
13. IPv4 address of the build server contacted by that workstation.
14. Engineering codename sent to that build server.
15. Serial number of the telemetry server certificate, lowercase hex, no separators.
16. ATT&CK technique ID for the web-protocol command channel used by those telemetry posts (`Txxxx.xxx`).
17. ATT&CK technique ID for the code-signing subversion on the staged service binary (`Txxxx.xxx`).
18. imphash of the staged service binary.


{
      "question": "Hostname of the workstation that retrieved the viewer installer",
      "answer": "GD-WKS-014"
    },
    {
      "question": "FQDN of the server that delivered that installer",
      "answer": "updates.goedo-support.com"
    },
    {
      "question": "SHA-256 of the installer bytes on the wire",
      "answer": "6d1d4c88adb62154d16ee2a10c43534d3ea80b005a61f34a632a84ab58c1fffa"
    },
    {
      "question": "UTC compile time of that installer",
      "answer": "2026-03-11 19:42:17"
    },
    {
      "question": "Campaign token carried in the installer",
      "answer": "OPAL-17"
    },
    {
      "question": "Subject common name on the code signature of the staged service binary",
      "answer": "Goedo Update Services Ltd"
    },
    {
      "question": "JA4 fingerprint of the TLS client that posts to the external telemetry host",
      "answer": "t13d311100_e8f1e7e78f70_d41ae481755e"
    },
    {
      "question": "Implant identifier presented by that client",
      "answer": "gdid-7f3a91c2"
    },
    {
      "question": "Interval, in whole seconds, between those telemetry posts",
      "answer": "90"
    },
    {
      "question": "Account name that requested a Kerberos TGT from that workstation",
      "answer": "m.visser"
    },
    {
      "question": "UNC path of the share that workstation connected to",
      "answer": "\\\\GD-FS02\\Optical"
    },
    {
      "question": "Distinguished name of the directory object that workstation searched for",
      "answer": "CN=Optical-Eng,OU=Groups,DC=goedo,DC=corp"
    },
    {
      "question": "IPv4 address of the build server contacted by that workstation",
      "answer": "10.17.8.40"
    },
    {
      "question": "Engineering codename sent to that build server",
      "answer": "HELIOSTAT-4"
    },
    {
      "question": "Serial number of the telemetry server certificate",
      "answer": "4a17c2e8"
    },
    {
      "question": "ATT&CK technique ID for the web-protocol command channel",
      "answer": "T1071.001"
    },
    {
      "question": "ATT&CK technique ID for the code-signing subversion on the staged service",
      "answer": "T1553.002"
    },
    {
      "question": "imphash of the staged service binary",
      "answer": "9fc55fdab3f8b7e7595385b148a7ba62"
    }