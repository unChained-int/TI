# MalwareBazaar – 02.01.2027 13:15 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `0cedfa83d196e95c42e7…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **50** |
| Höchster Score | **89.5/100** – 5b783b0fcac1d30a… |
| Häufigste Familie | **unbekannt** (65x) |
| Häufigster Typ | **elf** (49x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 5 Samples |
| MITRE gemappt | 35 Samples |
| Ø Dateigröße | 11.75 MB (σ=22.34) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 49 | 48.5%  █████████ |
| `apk` | 23 | 22.8%  ████ |
| `exe` | 17 | 16.8%  ███ |
| `sh` | 11 | 10.9%  ██ |
| `msi` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 65 | 64.4% |
| 2 | Mirai | 21 | 20.8% |
| 3 | Vidar | 5 | 5.0% |
| 4 | Prometei | 4 | 4.0% |
| 5 | ConnectWise | 1 | 1.0% |
| 6 | Linux | 1 | 1.0% |
| 7 | ELF:Downloader-BP [Trj] | 1 | 1.0% |
| 8 | Win64:Evo-gen [Trj] | 1 | 1.0% |
| 9 | Dakkatoni | 1 | 1.0% |
| 10 | RevStealer | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Linux-Malware | 25 | 24.8% | 45% |
| Botnet/IoT | 24 | 23.8% | 92% |
| RAT | 23 | 22.8% | 75% |
| Windows-Malware | 13 | 12.9% | 35% |
| Andere / Unbekannt | 7 | 6.9% | 20% |
| Infostealer | 5 | 5.0% | 95% |
| Loader | 2 | 2.0% | 70% |
| Cryptominer | 2 | 2.0% | 75% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 50 | 49.5% |
| 🟠 HOCH | 6 | 5.9% |
| 🟡 MITTEL | 38 | 37.6% |
| 🟢 NIEDRIG | 7 | 6.9% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [5b783b0fcac1d3…](https://bazaar.abuse.ch/sample/5b783b0fcac1d30a2dc834cb897a3d8538c982be174c51dd578ac33d564ca64b/) | Vidar | Infostealer | **89.5** | 🔴 KRITISCH | – | – | ? |
| [1defb8a5a7b04d…](https://bazaar.abuse.ch/sample/1defb8a5a7b04d4b27ea287e34df597530f608bde7df7472bb10c3ca1ecf19ca/) | Vidar | Infostealer | **88.2** | 🔴 KRITISCH | – | – | ? |
| [218668e9984285…](https://bazaar.abuse.ch/sample/218668e99842855a3f03c94e632981d13c7ac078f3f0785a65df5c6c103f9013/) | Vidar | Infostealer | **87.8** | 🔴 KRITISCH | – | – | ? |
| [2752374012a8ac…](https://bazaar.abuse.ch/sample/2752374012a8ac70ef88c2b4aa07894844c4da96267b5ccdbd945e95fc010a87/) | Vidar | Infostealer | **87.8** | 🔴 KRITISCH | – | – | ? |
| [9bce76298be552…](https://bazaar.abuse.ch/sample/9bce76298be552db3965644c05992cc91bec015dc07892fb98ea0b16786fc763/) | Vidar | Infostealer | **87.1** | 🔴 KRITISCH | 17.6% | 🟡 SCHWACH ERKANNT | ✗ |
| [c7336ffd644503…](https://bazaar.abuse.ch/sample/c7336ffd644503256f70f6db6b73a72662a247588109bf60e7b8c18038feca33/) | Mirai | Botnet/IoT | **83.9** | 🔴 KRITISCH | – | – | ? |
| [b36848957a3d3b…](https://bazaar.abuse.ch/sample/b36848957a3d3b39036199399009163799dd00bd9cb98ea22fb7a33b891c07be/) | Mirai | Botnet/IoT | **83.9** | 🔴 KRITISCH | – | – | ? |
| [d0346ad53b21bb…](https://bazaar.abuse.ch/sample/d0346ad53b21bbbc4ff1b45f86b5bb687d0a511eb504d2721fef40d386d5f35a/) | Mirai | Botnet/IoT | **83.2** | 🔴 KRITISCH | – | – | ? |
| [8afd9f0fd6390b…](https://bazaar.abuse.ch/sample/8afd9f0fd6390b81cd5f7c110b62f4454a364fdc8433c60429ba412f85cda89c/) | Mirai | Botnet/IoT | **83.2** | 🔴 KRITISCH | – | – | ? |
| [8c2a3b8ba8f45c…](https://bazaar.abuse.ch/sample/8c2a3b8ba8f45c2494eee863cf73a464623ee0e2f2a2f6e6c991e6a2cd0409df/) | Mirai | Botnet/IoT | **83.2** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 80.9% Erkennungsrate (6936/8575 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 80.9% | 6936/8575 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.4% | 6638/8575 |
| 6 | Ad-Aware | 75.0% | 3/4 |
| 7 | Kaspersky | 74.6% | 6396/8574 |
| 8 | Google | 71.3% | 6115/8571 |
| 9 | Tamiza | 69.6% | 190/273 |
| 10 | Rising | 68.6% | 5884/8575 |
| 11 | Varist | 65.9% | 5645/8570 |
| 12 | Tencent | 64.9% | 5417/8349 |
| 13 | Avast | 64.7% | 5547/8571 |
| 14 | AVG | 64.7% | 5547/8570 |
| 15 | huorong | 61.1% | 5236/8566 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 60 | 59.4% |
| 🤖 Android | 23 | 22.8% |
| 🪟 Windows | 18 | 17.8% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 66 | 65.3% |
| APK-Sideloading | 23 | 22.8% |
| Drive-By / Exploit-Kit | 10 | 9.9% |
| MaaS-Loader | 1 | 1.0% |
| Trojanisierte Software | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇺🇸 US | 47 | 46.5% |
| 2 | 🇨🇭 CH | 30 | 29.7% |
| 3 | 🇩🇪 DE | 14 | 13.9% |
| 4 | 🇹🇷 TR | 4 | 4.0% |
| 5 | 🌐 IE | 3 | 3.0% |
| 6 | 🇳🇱 NL | 2 | 2.0% |
| 7 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 35 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 23 |
| Lateral Movement | 23 |
| Credential Access | 10 |
| Collection | 10 |
| Exfiltration | 10 |
| Impact | 2 |

<details><summary>5b783b0fcac1d30a2dc8… – Vidar | 🔴 KRITISCH 89.5/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Credential Access | [T1555](https://attack.mitre.org/techniques/T1555/) | Credentials from Password Stores |
| Collection | [T1005](https://attack.mitre.org/techniques/T1005/) | Data from Local System |
| Exfiltration | [T1041](https://attack.mitre.org/techniques/T1041/) | Exfiltration Over C2 Channel |

</details>
<details><summary>1defb8a5a7b04d4b27ea… – Vidar | 🔴 KRITISCH 88.2/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Credential Access | [T1555](https://attack.mitre.org/techniques/T1555/) | Credentials from Password Stores |
| Collection | [T1005](https://attack.mitre.org/techniques/T1005/) | Data from Local System |
| Exfiltration | [T1041](https://attack.mitre.org/techniques/T1041/) | Exfiltration Over C2 Channel |

</details>
<details><summary>218668e99842855a3f03… – Vidar | 🔴 KRITISCH 87.8/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Credential Access | [T1555](https://attack.mitre.org/techniques/T1555/) | Credentials from Password Stores |
| Collection | [T1005](https://attack.mitre.org/techniques/T1005/) | Data from Local System |
| Exfiltration | [T1041](https://attack.mitre.org/techniques/T1041/) | Exfiltration Over C2 Channel |

</details>
<details><summary>2752374012a8ac70ef88… – Vidar | 🔴 KRITISCH 87.8/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Credential Access | [T1555](https://attack.mitre.org/techniques/T1555/) | Credentials from Password Stores |
| Collection | [T1005](https://attack.mitre.org/techniques/T1005/) | Data from Local System |
| Exfiltration | [T1041](https://attack.mitre.org/techniques/T1041/) | Exfiltration Over C2 Channel |

</details>
<details><summary>9bce76298be552db3965… – Vidar | 🔴 KRITISCH 87.1/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Credential Access | [T1555](https://attack.mitre.org/techniques/T1555/) | Credentials from Password Stores |
| Collection | [T1005](https://attack.mitre.org/techniques/T1005/) | Data from Local System |
| Exfiltration | [T1041](https://attack.mitre.org/techniques/T1041/) | Exfiltration Over C2 Channel |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [9bce76298be552db3965…](https://bazaar.abuse.ch/sample/9bce76298be552db3965644c05992cc91bec015dc07892fb98ea0b16786fc763/)

- **Familie:** Vidar
- **Erkannt von:** 13 von 74 Engines (17.6%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Win64:Evo-gen [Trj]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (13/74):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `Win64:Evo-gen [Trj]` |
| Avast | `Win64:Evo-gen [Trj]` |
| Avira | `TR/W64.Evo` |
| Bkav | `W32.Malware.79DA8611` |
| DeepInstinct | `MALICIOUS` |
| ESET-NOD32 | `Win64/GenKryptik.HUFD trojan` |
| F-Secure | `Trojan.TR/W64.Evo` |
| Google | `Detected` |
| Ikarus | `Trojan.WinGo.Crypt` |
| McAfeeD | `ti!9BCE76298BE5` |
| Rising | `Trojan.Kryptik!8.8 (TFE:28:Y5DwoqxpxjT)` |
| Tamiza | `ML:Win64/Generic.T5` |
| Tencent | `Win32.Trojan.W64.Qnkl` |

### [6946a36f3db73d8ea6e5…](https://bazaar.abuse.ch/sample/6946a36f3db73d8ea6e57ead5a4b323845246cb83a409ecc810aac16191d5862/)

- **Familie:** Linux
- **Erkannt von:** 40 von 74 Engines (54.0%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Trojan.Linux.Mozi.11
- **VT-Reputation:** 0
- **Microsoft Defender:** ✓ **JA** – `Trojan.Linux.Mozi.11`

**Erkennende Engines (40/74):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Trojan.Linux.Mozi.11` |
| AVG | `ELF:Agent-BMN [Trj]` |
| AhnLab-V3 | `Trojan/Linux.Truncpx.99968` |
| Antiy-AVL | `Trojan/Linux.Gafgyt.a` |
| Arcabit | `Trojan.Linux.Mozi.11` |
| Avast | `ELF:Agent-BMN [Trj]` |
| Avast-Mobile | `FileRepMalware [Trj]` |
| Avira | `TR/LINUX.Agent.BMN` |
| BitDefender 🛡️ | `Trojan.Linux.Mozi.11` |
| CTX | `elf.trojan.mozi` |
| ClamAV | `Unix.Malware.Generic-10008314-0` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.Packed.1255` |
| Elastic | `Linux.Packer.Patched.UPX` |
| Emsisoft | `Trojan.Linux.Mozi.11 (B)` |
| F-Secure | `Trojan.TR/LINUX.Agent.BMN` |
| Fortinet | `ELF/GenericKD.7945!tr` |
| GData | `Trojan.Linux.Mozi.11` |
| Google | `Detected` |
| Ikarus | `Trojan.Linux.Generic` |
| Jiangmin | `Backdoor.Linux.fmhj` |
| Lionic | `Trojan.Linux.Mozi.4!c` |
| MaxSecure | `Trojan.Malware.283528963.susgen.npe` |
| McAfeeD | `ti!6946A36F3DB7` |
| MicroWorld-eScan | `Trojan.Linux.Mozi.11` |
| Microsoft 🛡️ | `Trojan:Linux/Multiverze!rfn` |
| Rising | `Hacktool.Agent!8.335 (CLOUD)` |
| Sangfor | `Trojan.Linux.Multiverze.Vw8n` |
| Skyhigh | `GenericRXPI-ZM!85911EF5E1DE` |
| Sophos | `Mal/Generic-S` |
| Symantec | `Trojan.Multiverze!ATN` |
| Tencent | `Risktool.Linux.Agent.dt` |
| TrellixENS | `GenericRXPI-ZM!85911EF5E1DE` |
| TrendMicro | `Trojan.Linux.MULTIVERZE.USBLJ126` |
| TrendMicro-HouseCall | `Trojan.Linux.MULTIVERZE.USBLJ126` |
| VBA32 | `Trojan.Linux.Mirai` |
| VIPRE | `Trojan.Linux.Mozi.11` |
| Varist | `E32/Linux.H` |
| Zillya | `Backdoor.Mirai.Linux.92618` |
| alibabacloud | `Trojan:Linux/Multiverze.Gen` |

### [c8b38c75ba8591925d88…](https://bazaar.abuse.ch/sample/c8b38c75ba8591925d8823d51554f5f1e3313e469ff8f664a126affcdc18079a/)

- **Familie:** ELF:Downloader-BP [Trj]
- **Erkannt von:** 27 von 73 Engines (37.0%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:Downloader-BP [Trj]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (27/73):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:Downloader-BP [Trj]` |
| AhnLab-V3 | `Backdoor/Linux.VShell.XE272` |
| Antiy-AVL | `Trojan/Linux.SAgnt` |
| Avast | `ELF:Downloader-BP [Trj]` |
| Avast-Mobile | `ELF:Downloader-BR [Drp]` |
| Avira | `TR/LINUX.Downloade.BP` |
| ClamAV | `Unix.Downloader.Generic-10032902-0` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.DownLoader.2235` |
| ESET-NOD32 | `Linux/TrojanDownloader.Agent.IT trojan` |
| Elastic | `Linux.Generic.Threat` |
| F-Secure | `Trojan.TR/LINUX.Downloade.BP` |
| Fortinet | `ELF/Agent.IT!tr` |
| Google | `Detected` |
| Ikarus | `Trojan-Downloader.Linux.Agent` |
| Jiangmin | `Trojan.Linux.drq` |
| Kaspersky | `HEUR:Trojan.Linux.Agent.pm` |
| Microsoft 🛡️ | `Trojan:Linux/SAgnt.Q!MTB` |
| Rising | `Backdoor.VShell/Linux!1.1312B (CLASSIC)` |
| SentinelOne | `Static AI - Malicious ELF` |
| Sophos | `Linux/Dldr-WW` |
| Tamiza | `Backdoor:Linux/VShell.T1` |
| Tencent | `Trojan.Linux.Downloader.cbh` |
| Varist | `E64/Agent.BD.gen!Eldorado` |
| ZoneAlarm | `Linux/Dldr-WW` |
| alibabacloud | `Backdoor:Linux/Vshell.client.A` |
| huorong | `TrojanDownloader/Linux.Agent.bw` |

### [ddd701705e874047c04e…](https://bazaar.abuse.ch/sample/ddd701705e874047c04ea91beb1aaeeae281bd84c40a134916142b7a842e33d3/)

- **Familie:** Win64:Evo-gen [Trj]
- **Erkannt von:** 18 von 74 Engines (24.3%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Win64:Evo-gen [Trj]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (18/74):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `Win64:Evo-gen [Trj]` |
| Avast | `Win64:Evo-gen [Trj]` |
| Avira | `TR/W64.Evo` |
| Bkav | `W32.Malware.9F0E144` |
| CrowdStrike | `win/malicious_confidence_60% (D)` |
| Cynet | `Malicious (score: 99)` |
| DeepInstinct | `MALICIOUS` |
| ESET-NOD32 | `WinGo/GenKryptik.HWBN trojan` |
| Elastic | `malicious (high confidence)` |
| F-Secure | `Trojan.TR/W64.Evo` |
| Fortinet | `W64/Vidar.YI!tr` |
| Google | `Detected` |
| Ikarus | `Trojan-Spy.Win64.Agent` |
| Kaspersky | `HEUR:Trojan.Win64.Goshell.gen` |
| Malwarebytes | `Spyware.Vidar` |
| McAfeeD | `ti!DDD701705E87` |
| Microsoft 🛡️ | `Trojan:Win32/Wacatac.B!ml` |
| Symantec | `ML.Attribute.HighConfidence` |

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

- **elf** (49×)
- **apk** (23×)
- **Mirai** (20×)
- **exe** (16×)
- **signed** (14×)
- **http** (14×)
- **GhostBatRAT** (13×)
- **honeypot** (13×)
- **Torii** (12×)
- **cowrie** (11×)
- **sh** (11×)
- **Vidar** (10×)
- **iot-exploit** (10×)
- **xor-config** (10×)
- **ssh** (9×)

## Änderungen – 24h-Vergleich

- ↑ **unbekannt** +16 (49→65)
- ↓ **Mirai** -17 (38→21)
- neu: **Vidar** (5)
- ↓ **Prometei** -1 (5→4)
- neu: **ConnectWise** (1)
- neu: **Linux** (1)
- neu: **ELF:Downloader-BP [Trj]** (1)
- neu: **Win64:Evo-gen [Trj]** (1)
- neu: **Dakkatoni** (1)

## Änderungen – 7d-Vergleich

- ↑ **unbekannt** +11 (54→65)
- ↓ **Mirai** -12 (33→21)
- neu: **Vidar** (5)
- neu: **ConnectWise** (1)
- neu: **Linux** (1)
- neu: **ELF:Downloader-BP [Trj]** (1)
- neu: **Win64:Evo-gen [Trj]** (1)
- neu: **Dakkatoni** (1)
- weg: **njrat** (war 2)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 11.749 MB |
| σ Dateigröße | 22.335 MB |
| Ø Risiko-Score | 61.9/100 |
| Ø Klassifikations-Konfidenz | 63.6% |
| Samples mit VT | 5/101 |
| Samples mit MITRE | 35/101 |
| Eindeutige Familien | 10 |
| Eindeutige Tags | 43 |
| Unbekannte Familien | 7 (6.9%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 13:13 | [8e52a79b568e…](https://bazaar.abuse.ch/sample/8e52a79b568e2cccc8a2abf9c9e4daf5c44bfec40067d81d1cf949d612747552/) | `apk` | unbekannt | 81.3 | – | – | 🇺🇸US |
| 13:09 | [db56786e4204…](https://bazaar.abuse.ch/sample/db56786e4204feb069d8d0d5092d1be6221cb61d4323dfd3f3e4b5b5a6d90996/) | `apk` | unbekannt | 81.2 | – | – | 🇺🇸US |
| 13:01 | [aeed23fe064e…](https://bazaar.abuse.ch/sample/aeed23fe064ebfcf9e306b41bb03305a0839bf896c33c8dca54743aa12f483b3/) | `apk` | unbekannt | 81.1 | – | – | 🇺🇸US |
| 13:00 | [57d9f67f0833…](https://bazaar.abuse.ch/sample/57d9f67f08336a8555fcc565a8da0979d8dce190f39de45cec16adeb3b5c2955/) | `elf` | unbekannt | 43.1 | – | – | 🇳🇱NL |
| 13:00 | [d64929c7998b…](https://bazaar.abuse.ch/sample/d64929c7998b7672bfbdbec904b446f239915715512ee3cd26ae2dcea91d46dd/) | `elf` | unbekannt | 43.1 | – | – | 🇩🇪DE |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 02.01.2027 13:15 UTC*