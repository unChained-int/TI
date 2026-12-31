# MalwareBazaar – 31.12.2026 12:00 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `0cedfa83d196e95c42e7…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **67** |
| Höchster Score | **96.4/100** – a09267d29f96c96c… |
| Häufigste Familie | **unbekannt** (65x) |
| Häufigster Typ | **elf** (49x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 4 Samples |
| MITRE gemappt | 24 Samples |
| Ø Dateigröße | 9.66 MB (σ=20.36) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 49 | 48.5%  █████████ |
| `apk` | 35 | 34.7%  ██████ |
| `exe` | 5 | 5.0%   |
| `js` | 3 | 3.0%   |
| `sh` | 3 | 3.0%   |
| `dll` | 2 | 2.0%   |
| `zip` | 1 | 1.0%   |
| `msi` | 1 | 1.0%   |
| `bat` | 1 | 1.0%   |
| `hta` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 65 | 64.4% |
| 2 | Mirai | 23 | 22.8% |
| 3 | Prometei | 6 | 5.9% |
| 4 | WannaCry | 2 | 2.0% |
| 5 | RevStealer | 2 | 2.0% |
| 6 | Adware ( 00533fc61 ) | 1 | 1.0% |
| 7 | Hajime | 1 | 1.0% |
| 8 | ELF:Downloader-BP [Trj] | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| RAT | 37 | 36.6% | 75% |
| Linux-Malware | 24 | 23.8% | 45% |
| Botnet/IoT | 24 | 23.8% | 94% |
| Infostealer | 4 | 4.0% | 75% |
| Skript/Dropper | 3 | 3.0% | 35% |
| Loader | 2 | 2.0% | 70% |
| Ransomware | 2 | 2.0% | 95% |
| Windows-Malware | 2 | 2.0% | 35% |
| Andere / Unbekannt | 2 | 2.0% | 20% |
| Post-Exploitation | 1 | 1.0% | 75% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 67 | 66.3% |
| 🟠 HOCH | 3 | 3.0% |
| 🟡 MITTEL | 29 | 28.7% |
| 🟢 NIEDRIG | 2 | 2.0% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [a09267d29f96c9…](https://bazaar.abuse.ch/sample/a09267d29f96c96cdae515723511affadecdf4210b4842ad142a25fc445b9946/) | WannaCry | Ransomware | **96.4** | 🔴 KRITISCH | – | – | ? |
| [042889c7d19b1c…](https://bazaar.abuse.ch/sample/042889c7d19b1c7aec30d171c1e147953907146ff5eb81e3bfc29ca83e962658/) | WannaCry | Ransomware | **96.4** | 🔴 KRITISCH | – | – | ? |
| [9f49bcd0f85f19…](https://bazaar.abuse.ch/sample/9f49bcd0f85f1904fa3654cfaab3313be4a32f64a126b5cf087fc6d2ac5570c0/) | unbekannt | Post-Exploitat | **86.6** | 🔴 KRITISCH | – | – | ? |
| [79d8f765a4e0dd…](https://bazaar.abuse.ch/sample/79d8f765a4e0ddc42b021a0dfc5bcd15cdd7a2be93effd5ea4d8228b5ffe5e01/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |
| [87fbbf65d3ac80…](https://bazaar.abuse.ch/sample/87fbbf65d3ac80bde2d8b67812a93cdd481fbdbe78920ec7c79d80fcd2634c28/) | Mirai | Botnet/IoT | **84.0** | 🔴 KRITISCH | – | – | ? |
| [4c15e0c2a3b35e…](https://bazaar.abuse.ch/sample/4c15e0c2a3b35e1dd4b394fb78a6b403a978004a38cb032c25b4a5585b7275f7/) | Mirai | Botnet/IoT | **84.0** | 🔴 KRITISCH | – | – | ? |
| [c451996ae79a89…](https://bazaar.abuse.ch/sample/c451996ae79a8939ce2f486883cd7edaa4da5af5c22b9c376c0eb323258b1ff9/) | Mirai | Botnet/IoT | **84.0** | 🔴 KRITISCH | – | – | ? |
| [17a2578baa3a9f…](https://bazaar.abuse.ch/sample/17a2578baa3a9f071a32e35fd946992ae1507a6471f4ad7bc6d24db94f21662f/) | Mirai | Botnet/IoT | **84.0** | 🔴 KRITISCH | – | – | ? |
| [ed2c8806cbe4c0…](https://bazaar.abuse.ch/sample/ed2c8806cbe4c070002277d29d472dc2390829fe3c9154848274e88475171752/) | Mirai | Botnet/IoT | **83.6** | 🔴 KRITISCH | – | – | ? |
| [d3ff5e0069b7bd…](https://bazaar.abuse.ch/sample/d3ff5e0069b7bd4294fbd27c3e8579140e88df04f3b494a06598bbb242d63cbf/) | Mirai | Botnet/IoT | **83.6** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 80.9% Erkennungsrate (6923/8553 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 80.9% | 6923/8553 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.4% | 6617/8553 |
| 6 | Ad-Aware | 75.0% | 3/4 |
| 7 | Kaspersky | 74.6% | 6384/8552 |
| 8 | Google | 71.3% | 6095/8549 |
| 9 | Tamiza | 68.8% | 174/253 |
| 10 | Rising | 68.6% | 5865/8553 |
| 11 | Varist | 65.9% | 5634/8548 |
| 12 | Tencent | 64.9% | 5405/8327 |
| 13 | Avast | 64.7% | 5528/8549 |
| 14 | AVG | 64.7% | 5528/8548 |
| 15 | huorong | 61.2% | 5225/8544 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 52 | 51.5% |
| 🤖 Android | 35 | 34.7% |
| 🪟 Windows | 10 | 9.9% |
| 📦 Archiv | 3 | 3.0% |
| ❓ Unbekannt | 1 | 1.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 59 | 58.4% |
| APK-Sideloading | 35 | 34.7% |
| Drive-By / Exploit-Kit | 3 | 3.0% |
| Exploit / N-Day | 2 | 2.0% |
| Trojanisierte Software | 1 | 1.0% |
| MaaS-Loader | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇺🇸 US | 68 | 67.3% |
| 2 | 🇩🇪 DE | 22 | 21.8% |
| 3 | 🇫🇷 FR | 5 | 5.0% |
| 4 | 🌐 TW | 2 | 2.0% |
| 5 | 🌐 MY | 1 | 1.0% |
| 6 | 🇨🇿 CZ | 1 | 1.0% |
| 7 | 🇳🇱 NL | 1 | 1.0% |
| 8 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 24 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 24 |
| Lateral Movement | 24 |

<details><summary>79d8f765a4e0ddc42b02… – Mirai | 🔴 KRITISCH 84.2/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>87fbbf65d3ac80bde2d8… – Mirai | 🔴 KRITISCH 84.0/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [ea3e6ec63587232ea104…](https://bazaar.abuse.ch/sample/ea3e6ec63587232ea1046c04d956a9ab71ad6a7fa32ae2ed649fb838bc43d581/)

- **Familie:** Adware ( 00533fc61 )
- **Erkannt von:** 13 von 74 Engines (17.6%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Adware ( 00533fc61 )
- **VT-Reputation:** -12
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (13/74):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `Win64:MalwareX-gen [Trj]` |
| Avast | `Win64:MalwareX-gen [Trj]` |
| Avira | `TR/W64.MalwareX` |
| DrWeb | `Program.Unwanted.890` |
| ESET-NOD32 | `Win32/Tencent.M potentially unwanted application` |
| F-Secure | `Trojan.TR/W64.MalwareX` |
| Google | `Detected` |
| Ikarus | `Trojan.Win64.Silverfox` |
| K7AntiVirus | `Adware ( 00533fc61 )` |
| K7GW | `Adware ( 00533fc61 )` |
| Kaspersky | `HEUR:Trojan.Win64.Silverfox.gen` |
| Rising | `Malware.SwollenFile!1.E38A (CLASSIC)` |
| Zillya | `Trojan.BlackCRTD.Win32.8267` |

### [d162371b5d59eda4b08a…](https://bazaar.abuse.ch/sample/d162371b5d59eda4b08a4e13b89d090fba1c12fbb853a77f33211b8667a21ab6/)

- **Familie:** Mirai
- **Erkannt von:** 41 von 75 Engines (54.7%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Linux.Mozi.P
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Linux.Mozi.P`

**Erkennende Engines (41/75):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Linux.Mozi.P` |
| AVG | `ELF:Agent-BSC [Cryp]` |
| AhnLab-V3 | `Trojan/Linux.Mirai.307960` |
| Antiy-AVL | `Trojan[Backdoor]/Linux.Mirai` |
| Arcabit | `Linux.Mozi.P` |
| Avast | `ELF:Agent-BSC [Cryp]` |
| Avast-Mobile | `ELF:Agent-BSD [Cryp]` |
| Avira | `EXP/ELF.Agent.L.26` |
| BitDefender 🛡️ | `Linux.Mozi.P` |
| CTX | `elf.unknown.mozi` |
| ClamAV | `Unix.Trojan.Mozi-9840825-0` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.Packed.2018` |
| ESET-NOD32 | `Linux/Mozi.A trojan` |
| Elastic | `Linux.Packer.Patched.UPX` |
| Emsisoft | `Linux.Mozi.P (B)` |
| F-Secure | `Exploit.EXP/ELF.Agent.L.26` |
| Fortinet | `ELF/Mozi.1962!tr` |
| GData | `Linux.Mozi.P` |
| Google | `Detected` |
| Jiangmin | `Backdoor.Linux.fnqr` |
| Kaspersky | `HEUR:Backdoor.Linux.Mirai.r` |
| Lionic | `Trojan.Linux.Mirai.K!c` |
| McAfeeD | `ti!D162371B5D59` |
| MicroWorld-eScan | `Linux.Mozi.P` |
| Microsoft 🛡️ | `Trojan:Linux/Dakkatoni!rfn` |
| Rising | `Backdoor.Mirai!8.E05B (CLOUD)` |
| Sangfor | `Trojan.Linux.Save.Generic301` |
| Skyhigh | `GenericRXPR-AM!267678908AE4` |
| Sophos | `Mal/Generic-S` |
| Symantec | `Trojan.Gen.NPE` |
| Tencent | `Backdoor.Linux.Mirai.wao` |
| TrellixENS | `GenericRXPR-AM!267678908AE4` |
| TrendMicro | `TROJ_FRS.0NA103G823` |
| TrendMicro-HouseCall | `TROJ_FRS.0NA103G823` |
| VBA32 | `Trojan.Linux.Mozi` |
| VIPRE | `Linux.Mozi.P` |
| Varist | `E32/Mirai.AJR` |
| VirIT | `Linux.Mirai.HGK` |
| alibabacloud | `DDoS:Linux/mozi.83592073` |
| huorong | `Trojan/Linux.Mirai.cf` |

### [c1a6d75c34306c2802d1…](https://bazaar.abuse.ch/sample/c1a6d75c34306c2802d17d210e1589f8e79fd2165fcb4d38111006a2c97c5947/)

- **Familie:** ELF:Downloader-BP [Trj]
- **Erkannt von:** 28 von 73 Engines (38.4%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:Downloader-BP [Trj]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (28/73):**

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
| Skyhigh | `Downloader-FCQS!91B23CE2828C` |
| Sophos | `Linux/Dldr-WW` |
| Tamiza | `Backdoor:Linux/VShell.T1` |
| Tencent | `Trojan.Linux.Downloader.cbh` |
| Varist | `E64/Agent.BD.gen!Eldorado` |
| ZoneAlarm | `Linux/Dldr-WW` |
| alibabacloud | `Backdoor:Linux/Vshell.client.A` |
| huorong | `TrojanDownloader/Linux.Agent.bw` |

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

- **elf** (47×)
- **apk** (35×)
- **TAJAPPS** (35×)
- **honeypot** (30×)
- **GhostBatRAT** (29×)
- **cowrie** (25×)
- **signed** (25×)
- **Mirai** (24×)
- **ssh** (23×)
- **vshell** (7×)
- **Prometei** (6×)
- **BTMOBRAT** (4×)
- **exe** (4×)
- **browser-extension** (3×)
- **js** (3×)

## Änderungen – 24h-Vergleich

- ↑ **unbekannt** +18 (47→65)
- ↓ **Mirai** -15 (38→23)
- ↑ **Prometei** +3 (3→6)
- neu: **WannaCry** (2)
- ↑ **RevStealer** +1 (1→2)
- neu: **Adware ( 00533fc61 )** (1)
- neu: **ELF:Downloader-BP [Trj]** (1)
- weg: **njrat** (war 6)

## Änderungen – 7d-Vergleich

- ↑ **unbekannt** +13 (52→65)
- ↓ **Mirai** -11 (34→23)
- ↑ **Prometei** +2 (4→6)
- neu: **WannaCry** (2)
- neu: **RevStealer** (2)
- neu: **Adware ( 00533fc61 )** (1)
- neu: **Hajime** (1)
- neu: **ELF:Downloader-BP [Trj]** (1)
- weg: **njrat** (war 2)
- weg: **Snowlight** (war 2)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 9.665 MB |
| σ Dateigröße | 20.364 MB |
| Ø Risiko-Score | 68.8/100 |
| Ø Klassifikations-Konfidenz | 69.7% |
| Samples mit VT | 4/101 |
| Samples mit MITRE | 24/101 |
| Eindeutige Familien | 8 |
| Eindeutige Tags | 35 |
| Unbekannte Familien | 2 (2.0%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 11:56 | [ae52aac29409…](https://bazaar.abuse.ch/sample/ae52aac29409416e8a44a72e981e5f13a965d8a0bcb9de901123b0003febd3ba/) | `apk` | unbekannt | 81.2 | – | – | 🇺🇸US |
| 11:56 | [c02212ca54e0…](https://bazaar.abuse.ch/sample/c02212ca54e0ee853c5adaa1112deedc66a7ae9cda00b6d1d1871faf5d2c025b/) | `elf` | unbekannt | 43.3 | – | – | 🇺🇸US |
| 11:56 | [322b85188955…](https://bazaar.abuse.ch/sample/322b851889558bf8a8e3a09047d91d1aba915a5aa0cf6ee6a50bb903b3d05156/) | `apk` | unbekannt | 81.2 | – | – | 🇺🇸US |
| 11:55 | [c79ab6e38141…](https://bazaar.abuse.ch/sample/c79ab6e38141641478eae6e797667dfcbf292936fdb2e2cabd602bb8ac49cd45/) | `apk` | unbekannt | 81.2 | – | – | 🇺🇸US |
| 11:55 | [bc9a254718cf…](https://bazaar.abuse.ch/sample/bc9a254718cf86a266f54fc72893453e36308c273bc05652a85432d4410a10e9/) | `elf` | unbekannt | 43.3 | – | – | 🇺🇸US |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 31.12.2026 12:00 UTC*