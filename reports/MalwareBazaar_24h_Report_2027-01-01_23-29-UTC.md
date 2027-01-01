# MalwareBazaar – 01.01.2027 23:29 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `0cedfa83d196e95c42e7…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **74** |
| Höchster Score | **84.4/100** – 5926163daaf570ba… |
| Häufigste Familie | **Mirai** (48x) |
| Häufigster Typ | **elf** (68x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 4 Samples |
| MITRE gemappt | 49 Samples |
| Ø Dateigröße | 4.22 MB (σ=6.41) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 68 | 67.3%  █████████████ |
| `apk` | 14 | 13.9%  ██ |
| `sh` | 11 | 10.9%  ██ |
| `exe` | 5 | 5.0%   |
| `msi` | 1 | 1.0%   |
| `js` | 1 | 1.0%   |
| `jar` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | Mirai | 48 | 47.5% |
| 2 | unbekannt | 46 | 45.5% |
| 3 | CoinMiner | 2 | 2.0% |
| 4 | Linux | 1 | 1.0% |
| 5 | SilentNet | 1 | 1.0% |
| 6 | Hajime | 1 | 1.0% |
| 7 | Prometei | 1 | 1.0% |
| 8 | RevStealer | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Botnet/IoT | 60 | 59.4% | 91% |
| RAT | 14 | 13.9% | 75% |
| Linux-Malware | 12 | 11.9% | 45% |
| Cryptominer | 5 | 5.0% | 75% |
| Loader | 3 | 3.0% | 75% |
| Windows-Malware | 3 | 3.0% | 35% |
| Andere / Unbekannt | 3 | 3.0% | 20% |
| Worm | 1 | 1.0% | 75% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 74 | 73.3% |
| 🟠 HOCH | 10 | 9.9% |
| 🟡 MITTEL | 14 | 13.9% |
| 🟢 NIEDRIG | 3 | 3.0% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [5926163daaf570…](https://bazaar.abuse.ch/sample/5926163daaf570ba41a53329f07af01f89ad7f23daeed32ece91086fd1adba17/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [a29758e132d9ee…](https://bazaar.abuse.ch/sample/a29758e132d9ee788d61baf1a5ea6b19a9091aba84d06ac0905866e862cfda38/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [499c646c30d175…](https://bazaar.abuse.ch/sample/499c646c30d17520ea51a5cd39258dfd645bae4b32fda0089bd334c7fe06fc43/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [a67ca14e748604…](https://bazaar.abuse.ch/sample/a67ca14e7486047ad276fe8a7ad270143b8ee2798724df0abe550e6725e4b616/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [7241833508e0ce…](https://bazaar.abuse.ch/sample/7241833508e0ce776ceb9c04d767bbe202a9f470a65f7d6aabb1fb8245fbbc82/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |
| [4e29601c19a1ac…](https://bazaar.abuse.ch/sample/4e29601c19a1ac3d196c350023b1493a6f2cdee745335f4348c339475a5b1cd3/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |
| [3cc26918ae5bc4…](https://bazaar.abuse.ch/sample/3cc26918ae5bc4068be916a5a081bd852161dee8209c9deaedf73c128331cef0/) | Mirai | Botnet/IoT | **84.1** | 🔴 KRITISCH | – | – | ? |
| [4f0fe2155edef7…](https://bazaar.abuse.ch/sample/4f0fe2155edef739f08463187fe1c37459f9f1da1b25b8cca0aa50764cddb7cd/) | Mirai | Botnet/IoT | **83.9** | 🔴 KRITISCH | – | – | ? |
| [0b63de87ac136d…](https://bazaar.abuse.ch/sample/0b63de87ac136d964bfbabcc378a3ed1197fae18e0e83206faaa76917be76fa6/) | Mirai | Botnet/IoT | **83.9** | 🔴 KRITISCH | – | – | ? |
| [904a60e275728c…](https://bazaar.abuse.ch/sample/904a60e275728c094993b73c1c7d8605d39e47b026cfec054e6e7788243a11a6/) | Mirai | Botnet/IoT | **83.8** | 🔴 KRITISCH | – | – | ? |

### VT-Erkennung: Was bedeutet die Rate?

> ⚠️ **Niedrige Rate ≠ harmlos!** Eine Malware die nur 1/70 Engines erkennen = hochgradig evasiv.
> Sie ist GEFÄHRLICHER weil sie Antivirenprogramme umgeht.
> | Rate | Bedeutung | Farbe |
> |------|-----------|-------|
> | < 10% | ⚠️ KAUM ERKANNT – maximal evasiv | 🔴 ROT |
> | 10–40% | 🟡 SCHWACH ERKANNT | 🟠 ORANGE |
> | 40–70% | 🟠 MÄSSIG ERKANNT | 🟡 GELB |
> | ≥ 70% | ✅ GUT ERKANNT – breite Abdeckung | 🟢 GRÜN |

## AV-Zuverlässigkeit (Erkennungsrate pro Engine)

> Basiert auf allen bisher gesehenen VT-Ergebnissen.
> **Microsoft Defender** ist Pflicht-Check — wird immer explizit ausgewiesen.

**Microsoft Defender (Pflicht-Check):** 80.9% Erkennungsrate (6932/8568 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 80.9% | 6932/8568 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.4% | 6632/8568 |
| 6 | Ad-Aware | 75.0% | 3/4 |
| 7 | Kaspersky | 74.6% | 6393/8567 |
| 8 | Google | 71.3% | 6108/8564 |
| 9 | Tamiza | 69.9% | 186/266 |
| 10 | Rising | 68.6% | 5878/8568 |
| 11 | Varist | 65.9% | 5642/8563 |
| 12 | Tencent | 64.9% | 5413/8342 |
| 13 | Avast | 64.7% | 5540/8564 |
| 14 | AVG | 64.7% | 5540/8563 |
| 15 | huorong | 61.2% | 5234/8559 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 79 | 78.2% |
| 🤖 Android | 14 | 13.9% |
| 🪟 Windows | 6 | 5.9% |
| ❓ Unbekannt | 2 | 2.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 81 | 80.2% |
| APK-Sideloading | 14 | 13.9% |
| MaaS-Loader | 3 | 3.0% |
| Trojanisierte Software | 1 | 1.0% |
| Drive-By / Exploit-Kit | 1 | 1.0% |
| Phishing / E-Mail-Anhang | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 44 | 43.6% |
| 2 | 🇺🇸 US | 23 | 22.8% |
| 3 | 🇨🇭 CH | 15 | 14.9% |
| 4 | 🇫🇷 FR | 7 | 6.9% |
| 5 | 🇬🇧 GB | 4 | 4.0% |
| 6 | 🇹🇷 TR | 2 | 2.0% |
| 7 | 🇭🇺 HU | 2 | 2.0% |
| 8 | 🇸🇪 SE | 2 | 2.0% |
| 9 | 🇧🇷 BR | 1 | 1.0% |
| 10 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 49 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 48 |
| Lateral Movement | 48 |
| Impact | 1 |

<details><summary>5926163daaf570ba41a5… – Mirai | 🔴 KRITISCH 84.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>a29758e132d9ee788d61… – Mirai | 🔴 KRITISCH 84.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>499c646c30d17520ea51… – Mirai | 🔴 KRITISCH 84.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>a67ca14e7486047ad276… – Mirai | 🔴 KRITISCH 84.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>7241833508e0ce776ceb… – Mirai | 🔴 KRITISCH 84.2/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [6aac1d85d3b324b3ac4b…](https://bazaar.abuse.ch/sample/6aac1d85d3b324b3ac4b0ee8d4ebaaf6c4a251cad51c00980d87c2508d38d285/)

- **Familie:** Linux
- **Erkannt von:** 14 von 74 Engines (18.9%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Gen:Variant.Linux.Mirai.56
- **VT-Reputation:** 0
- **Microsoft Defender:** ✓ **JA** – `Gen:Variant.Linux.Mirai.56`

**Erkennende Engines (14/74):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Gen:Variant.Linux.Mirai.56` |
| Antiy-AVL | `Trojan/Linux.Alien` |
| Arcabit | `Trojan.Linux.Mirai.56` |
| BitDefender 🛡️ | `Gen:Variant.Linux.Mirai.56` |
| CTX | `elf.unknown.mirai` |
| ClamAV | `Unix.Trojan.Mirai-10058997-0` |
| ESET-NOD32 | `Linux/Agent_AGen.HW trojan` |
| Emsisoft | `Gen:Variant.Linux.Mirai.56 (B)` |
| GData | `Gen:Variant.Linux.Mirai.56` |
| Kaspersky | `HEUR:Trojan.Linux.Agent.zh` |
| MicroWorld-eScan | `Gen:Variant.Linux.Mirai.56` |
| Tamiza | `ML:Linux/Generic.T5` |
| VIPRE | `Gen:Variant.Linux.Mirai.56` |
| huorong | `Trojan/Linux.Mirai.pe` |

### [e94243761fdc0100ce3a…](https://bazaar.abuse.ch/sample/e94243761fdc0100ce3a75d098a85714ebad29effcff47f48a14ed90b4306ff8/)

- **Familie:** unbekannt
- **Erkannt von:** 0 von 1 Engines (0.0%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** –
- **VT-Reputation:** 0
- **Microsoft Defender:** ? (nicht in diesem VT-Scan)

### [77f5b9b2cad2a4031b02…](https://bazaar.abuse.ch/sample/77f5b9b2cad2a4031b0270e6273c0fe3ea051e19496733c1134f5c54910b295f/)

- **Familie:** Mirai
- **Erkannt von:** 47 von 75 Engines (62.7%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Trojan.Linux.Mozi.21
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Trojan.Linux.Mozi.21`

**Erkennende Engines (47/75):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Trojan.Linux.Mozi.21` |
| AVG | `ELF:Agent-BCV [Trj]` |
| AhnLab-V3 | `Trojan/Linux.Truncpx.26372` |
| Antiy-AVL | `Trojan[Backdoor]/Linux.Mirai` |
| Arcabit | `Trojan.Linux.Mozi.21` |
| Avast | `ELF:Agent-BCV [Trj]` |
| Avast-Mobile | `ELF:Agent-BCV [Trj]` |
| Avira | `EXP/ELF.Mirai.O` |
| BitDefender 🛡️ | `Trojan.Linux.Mozi.21` |
| CTX | `elf.trojan.mozi` |
| ClamAV | `Unix.Trojan.Mirai-7100807-0` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.Mirai.10589` |
| ESET-NOD32 | `Linux/Mozi.A trojan` |
| Elastic | `Linux.Generic.Threat` |
| Emsisoft | `Trojan.Linux.Mozi.21 (B)` |
| F-Secure | `Exploit.EXP/ELF.Mirai.O` |
| Fortinet | `ELF/Mirai.B!tr` |
| GData | `Trojan.Linux.Mozi.21` |
| Google | `Detected` |
| Gridinsoft | `Susp.U.XOREncoded.sd!yf` |
| Jiangmin | `Backdoor.Linux.fiyg` |
| Kaspersky | `HEUR:Backdoor.Linux.Mirai.b` |
| Kingsoft | `Linux.Backdoor.elf.2050727` |
| Lionic | `Trojan.Linux.Mirai.K!c` |
| MaxSecure | `Trojan.Malware.121218.susgen` |
| McAfeeD | `ti!77F5B9B2CAD2` |
| MicroWorld-eScan | `Trojan.Linux.Mozi.21` |
| Microsoft 🛡️ | `Backdoor:Linux/Mirai.I!xp` |
| NANO-Antivirus | `Trojan.ElfArm32.Mirai.ibnwgq` |
| Rising | `Backdoor.Mozi/Linux!1.10195 (CLASSIC)` |
| Sangfor | `Suspicious.Linux.Save.a` |
| SentinelOne | `Static AI - Malicious ELF` |
| Skyhigh | `GenericRXNL-ME!12602268C863` |
| Sophos | `Mal/Generic-S` |
| Symantec | `Trojan.Gen.NPE` |
| Tencent | `Backdoor.Linux.Mirai.ck` |
| TrellixENS | `GenericRXNL-ME!12602268C863` |
| TrendMicro | `TROJ_FRS.0NA103AU23` |
| TrendMicro-HouseCall | `TROJ_FRS.0NA103AU23` |
| VBA32 | `Trojan.Linux.Mirai` |
| VIPRE | `Trojan.Linux.Mozi.21` |
| Varist | `E32/Mozi.B` |
| VirIT | `Linux.Mirai.HFL` |
| Xcitium | `Malware@#1sjos6zj40ig0` |
| alibabacloud | `Backdoor:Linux/Mirai.A` |
| huorong | `Backdoor/Linux.Gafgyt.t` |

### [0cedfa83d196e95c42e7…](https://bazaar.abuse.ch/sample/0cedfa83d196e95c42e73855e847d3f890937b06690ebaee3ea26c7c65b05c1c/) ⭐ **WOCHEN-SAMPLE**

- **Familie:** RevStealer
- **Erkannt von:** 19 von 74 Engines (25.7%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Win64:MalwareX-gen [Misc]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (19/74):**

| Engine | Erkannter Name |
|--------|----------------|
| APEX | `Malicious` |
| AVG | `Win64:MalwareX-gen [Misc]` |
| AhnLab-V3 | `Packed/Win.MalwareX-gen.R815690` |
| Avast | `Win64:MalwareX-gen [Misc]` |
| Avira | `TR/W64.Agent` |
| Bkav | `W32.Malware.5B97FC28` |
| CrowdStrike | `win/malicious_confidence_90% (D)` |
| Cylance | `Unsafe` |
| Cynet | `Malicious (score: 99)` |
| ESET-NOD32 | `Win64/Packed.VMProtect.AC suspicious application` |
| Elastic | `malicious (high confidence)` |
| F-Secure | `Trojan.TR/W64.Agent` |
| Google | `Detected` |
| Ikarus | `Trojan-Spy.Win64.Agent` |
| Malwarebytes | `VMProtect.Trojan.MalPack.DDS` |
| Rising | `Trojan.Convagent!8.12323 (TFE:5:SZGnL9YSXyM)` |
| SentinelOne | `Static AI - Suspicious PE` |
| Symantec | `ML.Attribute.HighConfidence` |
| Tamiza | `ML:Win64/Generic.T5` |


## Top Tags

- **elf** (68×)
- **Mirai** (48×)
- **Torii** (24×)
- **telnet** (17×)
- **honeypot** (15×)
- **apk** (14×)
- **GhostBatRAT** (14×)
- **signed** (14×)
- **ddos** (11×)
- **TAJAPPS** (11×)
- **sh** (11×)
- **cowrie** (10×)
- **script** (9×)
- **ssh** (7×)
- **arm** (6×)

## Änderungen – 24h-Vergleich

- ↑ **Mirai** +19 (29→48)
- ↓ **unbekannt** -10 (56→46)
- ↑ **CoinMiner** +1 (1→2)
- neu: **Linux** (1)
- neu: **SilentNet** (1)
- neu: **Hajime** (1)
- ↓ **Prometei** -4 (5→1)
- weg: **VShell** (war 2)
- weg: **GhostBatRAT** (war 2)

## Änderungen – 7d-Vergleich

- ↑ **Mirai** +13 (35→48)
- ↓ **unbekannt** -5 (51→46)
- ↑ **CoinMiner** +1 (1→2)
- neu: **Linux** (1)
- neu: **SilentNet** (1)
- neu: **Hajime** (1)
- ↓ **Prometei** -3 (4→1)
- neu: **RevStealer** (1)
- weg: **njrat** (war 2)
- weg: **Snowlight** (war 2)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 4.223 MB |
| σ Dateigröße | 6.407 MB |
| Ø Risiko-Score | 73.0/100 |
| Ø Klassifikations-Konfidenz | 78.1% |
| Samples mit VT | 4/101 |
| Samples mit MITRE | 49/101 |
| Eindeutige Familien | 8 |
| Eindeutige Tags | 47 |
| Unbekannte Familien | 3 (3.0%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 23:20 | [5926163daaf5…](https://bazaar.abuse.ch/sample/5926163daaf570ba41a53329f07af01f89ad7f23daeed32ece91086fd1adba17/) | `elf` | Mirai | 84.4 | – | – | 🌐CH |
| 23:20 | [a29758e132d9…](https://bazaar.abuse.ch/sample/a29758e132d9ee788d61baf1a5ea6b19a9091aba84d06ac0905866e862cfda38/) | `elf` | Mirai | 84.4 | – | – | 🇩🇪DE |
| 23:16 | [864b4ba3b7da…](https://bazaar.abuse.ch/sample/864b4ba3b7da157e1b7d8baeb39f51db4af5a60141ad7e7971074510acd762ab/) | `apk` | unbekannt | 81.1 | – | – | 🇺🇸US |
| 23:16 | [499c646c30d1…](https://bazaar.abuse.ch/sample/499c646c30d17520ea51a5cd39258dfd645bae4b32fda0089bd334c7fe06fc43/) | `elf` | Mirai | 84.4 | – | – | 🇫🇷FR |
| 23:14 | [a67ca14e7486…](https://bazaar.abuse.ch/sample/a67ca14e7486047ad276fe8a7ad270143b8ee2798724df0abe550e6725e4b616/) | `elf` | Mirai | 84.4 | – | – | 🇩🇪DE |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 01.01.2027 23:29 UTC*