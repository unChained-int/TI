# MalwareBazaar – 01.01.2027 17:59 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `0cedfa83d196e95c42e7…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **68** |
| Höchster Score | **96.3/100** – e4d6d3005df449fd… |
| Häufigste Familie | **Mirai** (42x) |
| Häufigster Typ | **elf** (60x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 3 Samples |
| MITRE gemappt | 45 Samples |
| Ø Dateigröße | 6.69 MB (σ=12.36) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 60 | 59.4%  ███████████ |
| `apk` | 23 | 22.8%  ████ |
| `exe` | 11 | 10.9%  ██ |
| `sh` | 6 | 5.9%  █ |
| `dll` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | Mirai | 42 | 41.6% |
| 2 | unbekannt | 39 | 38.6% |
| 3 | Prometei | 7 | 6.9% |
| 4 | RatHat | 3 | 3.0% |
| 5 | GhostBatRAT | 2 | 2.0% |
| 6 | RemusStealer | 1 | 1.0% |
| 7 | WannaCry | 1 | 1.0% |
| 8 | PGBSLoader | 1 | 1.0% |
| 9 | VShell | 1 | 1.0% |
| 10 | Ngioweb | 1 | 1.0% |
| 11 | CoinMiner | 1 | 1.0% |
| 12 | GodPotato | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Botnet/IoT | 45 | 44.6% | 94% |
| RAT | 23 | 22.8% | 75% |
| Linux-Malware | 16 | 15.8% | 45% |
| Windows-Malware | 7 | 6.9% | 35% |
| Andere / Unbekannt | 4 | 4.0% | 20% |
| Infostealer | 2 | 2.0% | 75% |
| Loader | 2 | 2.0% | 70% |
| Ransomware | 1 | 1.0% | 95% |
| Cryptominer | 1 | 1.0% | 75% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 68 | 67.3% |
| 🟠 HOCH | 6 | 5.9% |
| 🟡 MITTEL | 23 | 22.8% |
| 🟢 NIEDRIG | 4 | 4.0% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [e4d6d3005df449…](https://bazaar.abuse.ch/sample/e4d6d3005df449fde67c7f8572cb6f059e0debfc65d33f0cb0597f4814082f7d/) | WannaCry | Ransomware | **96.3** | 🔴 KRITISCH | – | – | ? |
| [139231b33961ed…](https://bazaar.abuse.ch/sample/139231b33961edc6d8216950ea65802cb86f33fd6be1c2bc776df65ca6ce0ed6/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |
| [87f2908ca77e98…](https://bazaar.abuse.ch/sample/87f2908ca77e98a5df7692ba6709cc261ecdf7b2f3834bb37c8dac77b43e87ea/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |
| [c96cdf9a775da9…](https://bazaar.abuse.ch/sample/c96cdf9a775da9e159b486246fe793388f4d1723a9e0800d047c2438f10a5c6c/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |
| [b71d0f0dea0bef…](https://bazaar.abuse.ch/sample/b71d0f0dea0bef9546ac272707658d3e989ca2bbe6e715c135abcf8200e9ea84/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |
| [22983f8c9266e8…](https://bazaar.abuse.ch/sample/22983f8c9266e8c612a0e0dc518b5075517047f5f165a7ee29f15a87000014d1/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |
| [32289880261760…](https://bazaar.abuse.ch/sample/32289880261760b6348c1d6bb237a91e42d397a2af88c7814b504288ee10facf/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |
| [c92288b680285e…](https://bazaar.abuse.ch/sample/c92288b680285e02e29ff140d2527a02b6e0745adb5204d9b30e844ddd536100/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |
| [78e75ab66dd0ce…](https://bazaar.abuse.ch/sample/78e75ab66dd0ce94ba4c9c0e7f9aa45d2dce996fdc2473228b6c306a43c22f1c/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |
| [d50deef1935570…](https://bazaar.abuse.ch/sample/d50deef1935570c46ca02c0e20a1875c4f50eb256fa0dbc1f87b7ebb66c534b2/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 80.9% Erkennungsrate (6931/8565 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 80.9% | 6931/8565 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.4% | 6629/8565 |
| 6 | Ad-Aware | 75.0% | 3/4 |
| 7 | Kaspersky | 74.6% | 6391/8564 |
| 8 | Google | 71.3% | 6106/8561 |
| 9 | Tamiza | 69.7% | 184/264 |
| 10 | Rising | 68.6% | 5876/8565 |
| 11 | Varist | 65.9% | 5641/8560 |
| 12 | Tencent | 64.9% | 5412/8339 |
| 13 | Avast | 64.7% | 5538/8561 |
| 14 | AVG | 64.7% | 5538/8560 |
| 15 | huorong | 61.2% | 5232/8556 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 66 | 65.3% |
| 🤖 Android | 23 | 22.8% |
| 🪟 Windows | 12 | 11.9% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 75 | 74.3% |
| APK-Sideloading | 23 | 22.8% |
| MaaS-Loader | 2 | 2.0% |
| Exploit / N-Day | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇺🇸 US | 37 | 36.6% |
| 2 | 🇩🇪 DE | 29 | 28.7% |
| 3 | 🌐 IE | 12 | 11.9% |
| 4 | 🇳🇱 NL | 9 | 8.9% |
| 5 | 🇫🇷 FR | 8 | 7.9% |
| 6 | 🇨🇭 CH | 2 | 2.0% |
| 7 | 🇮🇩 ID | 1 | 1.0% |
| 8 | 🌐 TW | 1 | 1.0% |
| 9 | 🌐 MY | 1 | 1.0% |
| 10 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 45 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 44 |
| Lateral Movement | 44 |
| Credential Access | 1 |
| Collection | 1 |
| Exfiltration | 1 |

<details><summary>139231b33961edc6d821… – Mirai | 🔴 KRITISCH 84.2/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>87f2908ca77e98a5df76… – Mirai | 🔴 KRITISCH 84.2/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>c96cdf9a775da9e159b4… – Mirai | 🔴 KRITISCH 84.2/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>b71d0f0dea0bef9546ac… – Mirai | 🔴 KRITISCH 84.2/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [c5d8d75c17e1de6ac698…](https://bazaar.abuse.ch/sample/c5d8d75c17e1de6ac698834e684fd3c0d79623c75b5ca97ca241a26b96314eec/)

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
| Avira | `TR/LINUX.Agent.BCV` |
| BitDefender 🛡️ | `Trojan.Linux.Mozi.21` |
| CAT-QuickHeal | `Elf.Backdoor.A27780102` |
| CTX | `elf.trojan.mirai` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.Mirai.4873` |
| ESET-NOD32 | `Linux/Mozi.A trojan` |
| Elastic | `Linux.Generic.Threat` |
| Emsisoft | `Trojan.Linux.Mozi.21 (B)` |
| F-Secure | `Trojan.TR/LINUX.Agent.BCV` |
| Fortinet | `ELF/Mirai.B!tr` |
| GData | `Trojan.Linux.Mozi.21` |
| Google | `Detected` |
| Ikarus | `LINUX.Agent` |
| Jiangmin | `Backdoor.Linux.fiyg` |
| K7GW | `Trojan ( 0040f08a1 )` |
| Kaspersky | `HEUR:Backdoor.Linux.Mirai.b` |
| Kingsoft | `Linux.Backdoor.Mirai.b` |
| Lionic | `Trojan.Linux.Mirai.K!c` |
| MaxSecure | `Trojan.Malware.121218.susgen` |
| McAfeeD | `ti!C5D8D75C17E1` |
| MicroWorld-eScan | `Trojan.Linux.Mozi.21` |
| Microsoft 🛡️ | `Backdoor:Linux/Mirai.I!xp` |
| Rising | `Backdoor.Mozi/Linux!1.10195 (CLASSIC)` |
| Sangfor | `Backdoor.Linux.Mirai.Vhe2` |
| SentinelOne | `Static AI - Malicious ELF` |
| Skyhigh | `GenericRXMU-XC!CD9BB9613305` |
| Sophos | `Mal/Generic-S` |
| Symantec | `Linux.Mirai` |
| Tencent | `Backdoor.Linux.Mirai.ck` |
| TrellixENS | `GenericRXMU-XC!CD9BB9613305` |
| TrendMicro | `Backdoor.Linux.MIRAI.USBLI626` |
| TrendMicro-HouseCall | `Backdoor.Linux.MIRAI.USBLI626` |
| VBA32 | `Trojan.Linux.Mirai` |
| VIPRE | `Trojan.Linux.Mozi.21` |
| Varist | `E32/Mozi.B` |
| VirIT | `Linux.Mirai.HFL` |
| Zillya | `Trojan.Mirai.Linux.74014` |
| alibabacloud | `DDoS:Linux/Mirai.I9vQ` |
| huorong | `Trojan/Linux.Agent.cp` |

### [cd689198339fbab3edbb…](https://bazaar.abuse.ch/sample/cd689198339fbab3edbb4206f891c96eb7eb83311e6d8d170a6de2224835b560/)

- **Familie:** VShell
- **Erkannt von:** 27 von 73 Engines (37.0%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:Downloader-BP [Trj]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (27/73):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:Downloader-BP [Trj]` |
| AhnLab-V3 | `Downloader/Linux.Agent` |
| Antiy-AVL | `Trojan/Linux.Multiverze` |
| Avast | `ELF:Downloader-BP [Trj]` |
| Avast-Mobile | `ELF:Downloader-BR [Drp]` |
| Avira | `TR/LINUX.Downloade.BP` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.DownLoader.2312` |
| ESET-NOD32 | `Linux/TrojanDownloader.Agent.IT trojan` |
| Elastic | `Linux.Generic.Threat` |
| F-Secure | `Trojan.TR/LINUX.Downloade.BP` |
| Fortinet | `ELF/Agent.IT!tr` |
| Google | `Detected` |
| Ikarus | `Trojan-Downloader.Linux.Agent` |
| Jiangmin | `Trojan.Linux.dws` |
| Kaspersky | `HEUR:Trojan.Linux.Agent.pm` |
| Microsoft 🛡️ | `Trojan:Linux/SAgnt.AI!MTB` |
| Rising | `Backdoor.VShell/Linux!1.13129 (CLASSIC)` |
| SentinelOne | `Static AI - Malicious ELF` |
| Sophos | `Linux/Dldr-WW` |
| Tamiza | `Backdoor:Linux/VShell.T1` |
| Tencent | `Trojan.Linux.Downloader.cbh` |
| TrellixENS | `Downloader-FCSM!3C4C016C4F64` |
| Varist | `E32/Agent.BE.gen!Eldorado` |
| ZoneAlarm | `Linux/Dldr-WW` |
| alibabacloud | `Backdoor:Linux/Vshell.client.A` |
| huorong | `TrojanDownloader/Linux.Agent.ab!crit` |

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

- **elf** (58×)
- **Mirai** (30×)
- **apk** (23×)
- **TAJAPPS** (23×)
- **Torii** (18×)
- **signed** (17×)
- **honeypot** (16×)
- **GhostBatRAT** (15×)
- **mirai** (14×)
- **exe** (10×)
- **upx-dec** (9×)
- **upx** (9×)
- **RatHat** (8×)
- **cowrie** (7×)
- **Prometei** (7×)

## Änderungen – 24h-Vergleich

- ↑ **Mirai** +13 (29→42)
- ↓ **unbekannt** -21 (60→39)
- ↑ **Prometei** +4 (3→7)
- neu: **RatHat** (3)
- ↑ **GhostBatRAT** +1 (1→2)
- neu: **RemusStealer** (1)
- neu: **WannaCry** (1)
- neu: **PGBSLoader** (1)
- ↓ **VShell** -1 (2→1)
- neu: **Ngioweb** (1)
- weg: **njrat** (war 2)

## Änderungen – 7d-Vergleich

- ↑ **Mirai** +7 (35→42)
- ↓ **unbekannt** -12 (51→39)
- ↑ **Prometei** +4 (3→7)
- neu: **RatHat** (3)
- neu: **GhostBatRAT** (2)
- neu: **RemusStealer** (1)
- neu: **WannaCry** (1)
- neu: **PGBSLoader** (1)
- neu: **Ngioweb** (1)
- weg: **njrat** (war 2)
- weg: **Snowlight** (war 2)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 6.687 MB |
| σ Dateigröße | 12.358 MB |
| Ø Risiko-Score | 70.0/100 |
| Ø Klassifikations-Konfidenz | 73.7% |
| Samples mit VT | 3/101 |
| Samples mit MITRE | 45/101 |
| Eindeutige Familien | 13 |
| Eindeutige Tags | 42 |
| Unbekannte Familien | 4 (4.0%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 17:47 | [afa2aa629c23…](https://bazaar.abuse.ch/sample/afa2aa629c237bfde7edb83795747110d630d63cbec80b9acadb9f31d0e6cc79/) | `apk` | unbekannt | 81.1 | – | – | 🇺🇸US |
| 17:46 | [1a4fb73cc687…](https://bazaar.abuse.ch/sample/1a4fb73cc687dea65ad783d28437b3469505770b70cf82bd20bd4a075c77af72/) | `apk` | unbekannt | 81.1 | – | – | 🇺🇸US |
| 17:45 | [9f4e9733e940…](https://bazaar.abuse.ch/sample/9f4e9733e940fa592138d371d14e113fd22830cec0a27866023ed9fa1980269b/) | `apk` | unbekannt | 81.1 | – | – | 🇺🇸US |
| 17:38 | [4573e158e8c2…](https://bazaar.abuse.ch/sample/4573e158e8c290239f17b78ee029588ca8d1fb1d8a495a08565e786683cdf1e6/) | `exe` | unbekannt | 38.8 | – | – | 🇺🇸US |
| 17:36 | [139231b33961…](https://bazaar.abuse.ch/sample/139231b33961edc6d8216950ea65802cb86f33fd6be1c2bc776df65ca6ce0ed6/) | `elf` | Mirai | 84.2 | – | – | 🇳🇱NL |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 01.01.2027 17:59 UTC*