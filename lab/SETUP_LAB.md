# Setup Lab Isolasi (Peran B)

> Diisi oleh Peran B. Harus cukup jelas sehingga anggota lain bisa membangun ulang lab dari nol.

## Desain yang direkomendasikan

```
┌──────────── VirtualBox "Internal Network" (tanpa NAT, tanpa internet) ────────────┐
│                                                                                    │
│   VM Android (rooted)                      VM Gateway Linux (REMnux / Ubuntu)      │
│   - Genymotion / Android-x86     ───────►  - fake DNS: semua nama → IP gateway     │
│   - frida-server                           - INetSim (HTTP/HTTPS/SMTP/... palsu)   │
│   - CA mitmproxy di system store           - mitmproxy (transparent) → flows.har   │
│   gateway & DNS = IP VM Gateway            - log DNS → dns.log                     │
└────────────────────────────────────────────────────────────────────────────────────┘
```

## Langkah setup
- [ ] TODO

## Bukti isolasi (wajib, dipakai di laporan & demo)
- [ ] Dari Android: `ping 8.8.8.8` → gagal
- [ ] Dari Android: `nslookup google.com` → dijawab IP fake server
- [ ] Request HTTP dari Android tercatat di mitmproxy & dijawab INetSim
- [ ] Screenshot/log disimpan

## Reset ke kondisi bersih
- [ ] TODO (snapshot)
