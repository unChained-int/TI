# MalwareBazaar – 29.11.2026 09:59 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `c7937a0589cfc76c51ef…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **33** |
| Höchster Score | **94.2/100** – 826e1089e83a3802… |
| Häufigste Familie | **unbekannt** (24x) |
| Häufigster Typ | **elf** (56x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 5 Samples |
| MITRE gemappt | 21 Samples |
| Ø Dateigröße | 2.75 MB (σ=4.98) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 56 | 55.4%  ███████████ |
| `exe` | 28 | 27.7%  █████ |
| `macho` | 5 | 5.0%   |
| `bat` | 4 | 4.0%   |
| `sh` | 3 | 3.0%   |
| `js` | 2 | 2.0%   |
| `ps1` | 2 | 2.0%   |
| `lnk` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 24 | 23.8% |
| 2 | Prometei | 12 | 11.9% |
| 3 | Mirai | 11 | 10.9% |
| 4 | Snowlight | 10 | 9.9% |
| 5 | CatStorm | 9 | 8.9% |
| 6 | VShell | 5 | 5.0% |
| 7 | SalatStealer | 4 | 4.0% |
| 8 | QuasarRAT | 4 | 4.0% |
| 9 | RevStealer | 3 | 3.0% |
| 10 | CoinMiner | 3 | 3.0% |
| 11 | Vidar | 3 | 3.0% |
| 12 | AMOS | 2 | 2.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Linux-Malware | 39 | 38.6% | 45% |
| Infostealer | 15 | 14.9% | 82% |
| Botnet/IoT | 13 | 12.9% | 92% |
| Windows-Malware | 10 | 9.9% | 35% |
| Andere / Unbekannt | 7 | 6.9% | 20% |
| RAT | 5 | 5.0% | 95% |
| Skript/Dropper | 4 | 4.0% | 35% |
| Cryptominer | 3 | 3.0% | 75% |
| Ransomware | 2 | 2.0% | 95% |
| Post-Exploitation | 2 | 2.0% | 95% |
| Trojaner | 1 | 1.0% | 65% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 33 | 32.7% |
| 🟠 HOCH | 8 | 7.9% |
| 🟡 MITTEL | 43 | 42.6% |
| 🟢 NIEDRIG | 17 | 16.8% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [826e1089e83a38…](https://bazaar.abuse.ch/sample/826e1089e83a3802c831b77a3a65e5063b20427b8a4461da6ae7faf93e405d10/) | WannaCry | Ransomware | **94.2** | 🔴 KRITISCH | – | – | ? |
| [6750d98e7a91b9…](https://bazaar.abuse.ch/sample/6750d98e7a91b91406136dbdb3d6f55725003a2f5ab7d69c1196e7f9207712ac/) | WannaCry | Ransomware | **94.2** | 🔴 KRITISCH | – | – | ? |
| [3c2b33e46944de…](https://bazaar.abuse.ch/sample/3c2b33e46944de1c2272f90e7273a070298e6412fbfd429a7dfc8300124c83b7/) | Sliver | Post-Exploitat | **90.7** | 🔴 KRITISCH | – | – | ? |
| [85714cc329c072…](https://bazaar.abuse.ch/sample/85714cc329c072ad145960d1465af250f2a71941f981b7951abbe2b90f47f8f2/) | AMOS | Infostealer | **88.3** | 🔴 KRITISCH | – | – | ? |
| [1e25cf4bb97e51…](https://bazaar.abuse.ch/sample/1e25cf4bb97e51793c7bfbafc5b2e67eda9dcac1e189a1ff393d79930dd51858/) | AMOS | Infostealer | **88.3** | 🔴 KRITISCH | – | – | ? |
| [40b7e58a990485…](https://bazaar.abuse.ch/sample/40b7e58a9904851028105175a8bfb1fa0e483793aea0f1eb0c2564d1d9d422de/) | Vidar | Infostealer | **88.2** | 🔴 KRITISCH | – | – | ? |
| [79915da26e6a0f…](https://bazaar.abuse.ch/sample/79915da26e6a0f8d1b19ad5678fee78aab8357f93405f1044896f12e95abfea3/) | Vidar | Infostealer | **88.2** | 🔴 KRITISCH | – | – | ? |
| [c8394df9271032…](https://bazaar.abuse.ch/sample/c8394df92710328d785b8581a90f856d09f9f0907c94250092b752626ef72156/) | Sliver | Post-Exploitat | **85.7** | 🔴 KRITISCH | 25.0% | 🟡 SCHWACH ERKANNT | ✓ |
| [e29356ba8906ab…](https://bazaar.abuse.ch/sample/e29356ba8906ab4aa54aa437318f952f8e496289b86f39465880faa6126610e3/) | AsyncRAT | RAT | **84.6** | 🔴 KRITISCH | – | – | ? |
| [b4e2851b90b8b5…](https://bazaar.abuse.ch/sample/b4e2851b90b8b5d991bb421d03e7fa5ab5e7836316c0ad36a49eca881ef13f65/) | QuasarRAT | RAT | **84.2** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.2% Erkennungsrate (6649/8188 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.0% | 23/25 |
| 2 | Microsoft 🛡️ | 81.2% | 6649/8188 |
| 3 | McAfee-GW-Edition | 80.0% | 4/5 |
| 4 | MAX | 80.0% | 8/10 |
| 5 | ESET-NOD32 | 77.5% | 6347/8188 |
| 6 | Kaspersky | 75.5% | 6178/8187 |
| 7 | Ad-Aware | 75.0% | 3/4 |
| 8 | Google | 71.3% | 5836/8184 |
| 9 | Rising | 68.7% | 5623/8188 |
| 10 | Varist | 66.1% | 5412/8183 |
| 11 | Tencent | 65.3% | 5200/7962 |
| 12 | Avast | 65.1% | 5329/8184 |
| 13 | AVG | 65.1% | 5329/8183 |
| 14 | McAfeeD | 61.3% | 5014/8180 |
| 15 | huorong | 61.1% | 4997/8180 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 66 | 65.3% |
| 🪟 Windows | 29 | 28.7% |
| 🍎 macOS | 5 | 5.0% |
| ❓ Unbekannt | 1 | 1.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 94 | 93.1% |
| Trojanisierte Software | 3 | 3.0% |
| Drive-By / Exploit-Kit | 2 | 2.0% |
| Exploit / N-Day | 2 | 2.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇺🇸 US | 40 | 39.6% |
| 2 | 🇩🇪 DE | 23 | 22.8% |
| 3 | 🇫🇷 FR | 22 | 21.8% |
| 4 | 🇸🇬 SG | 6 | 5.9% |
| 5 | 🇨🇭 CH | 4 | 4.0% |
| 6 | 🇪🇸 ES | 3 | 3.0% |
| 7 | 🌐 EG | 1 | 1.0% |
| 8 | 🇳🇱 NL | 1 | 1.0% |
| 9 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 21 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 13 |
| Lateral Movement | 13 |
| Exfiltration | 7 |
| Command and Control | 5 |
| Credential Access | 3 |
| Collection | 3 |
| Execution | 1 |


## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [19a702f67e2e5643d6b3…](https://bazaar.abuse.ch/sample/19a702f67e2e5643d6b39523674384859e617a59310eb97a9a89be4426aabe5a/)

- **Familie:** Vidar
- **Erkannt von:** 37 von 72 Engines (51.4%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Gen:Variant.Dropper.672
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Gen:Variant.Dropper.672`

**Erkennende Engines (37/72):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Gen:Variant.Dropper.672` |
| AVG | `Win64:Evo-gen [Trj]` |
| AhnLab-V3 | `Trojan/Win.Generic.R773315` |
| Arcabit | `Trojan.Dropper.672` |
| Avast | `Win64:Evo-gen [Trj]` |
| Avira | `TR/W64.Evo` |
| BitDefender 🛡️ | `Gen:Variant.Dropper.672` |
| Bkav | `W32.Malware.6E21468C` |
| CTX | `dll.dropper.generic` |
| CrowdStrike | `win/malicious_confidence_60% (D)` |
| Cynet | `Malicious (score: 99)` |
| ESET-NOD32 | `WinGo/Kryptik.UX trojan` |
| Elastic | `malicious (high confidence)` |
| Emsisoft | `Gen:Variant.Dropper.672 (B)` |
| F-Secure | `Trojan.TR/W64.Evo` |
| Fortinet | `W64/MALD2.3301!tr` |
| GData | `Gen:Variant.Dropper.672` |
| Google | `Detected` |
| Ikarus | `Trojan.Win64.Vidar` |
| K7AntiVirus | `Trojan ( 006df3b41 )` |
| K7GW | `Trojan ( 006df3b41 )` |
| Kaspersky | `Trojan.Win64.Agent.smgtvj` |
| Lionic | `Trojan.Win64.Agent.4!c` |
| Malwarebytes | `Trojan.Loader` |
| MaxSecure | `Trojan.Malware.328790041.susgen` |
| McAfeeD | `Trojan:Win/Dllhijack.EAT` |
| MicroWorld-eScan | `Gen:Variant.Dropper.672` |
| Microsoft 🛡️ | `Trojan:Win64/Vidar.CMX!MTB` |
| Rising | `Trojan.ShellCodeRunner/x64!1.147B3 (CLASSIC)` |
| SentinelOne | `Static AI - Malicious PE` |
| Sophos | `Troj/Krypt-AYR` |
| Symantec | `ML.Attribute.HighConfidence` |
| Tencent | `Backdoor.Win64.Gsb.16004167` |
| VIPRE | `Gen:Variant.Dropper.672` |
| Varist | `W64/Agent.MUL2.gen!Eldorado` |
| ZoneAlarm | `Troj/Krypt-AYR` |
| huorong | `Trojan/Loader.xw` |

### [c8394df92710328d785b…](https://bazaar.abuse.ch/sample/c8394df92710328d785b8581a90f856d09f9f0907c94250092b752626ef72156/)

- **Familie:** Sliver
- **Erkannt von:** 18 von 72 Engines (25.0%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Gen:Variant.Linux.Sliver.13
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Gen:Variant.Linux.Sliver.13`

**Erkennende Engines (18/72):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Gen:Variant.Linux.Sliver.13` |
| AVG | `MacOS:Agent-CAS [Trj]` |
| Arcabit | `Trojan.Linux.Sliver.13` |
| Avast | `MacOS:Agent-CAS [Trj]` |
| BitDefender 🛡️ | `Gen:Variant.Linux.Sliver.13` |
| CTX | `elf.unknown.sliver` |
| ESET-NOD32 | `Linux/Packed.Obfuscated.B suspicious application` |
| Emsisoft | `Gen:Variant.Linux.Sliver.13 (B)` |
| GData | `Gen:Variant.Linux.Sliver.13` |
| Google | `Detected` |
| Kaspersky | `HEUR:Trojan.Multi.MalGO.gen` |
| MicroWorld-eScan | `Gen:Variant.Linux.Sliver.13` |
| Microsoft 🛡️ | `Trojan:Script/Wacatac.B!ml` |
| SentinelOne | `Static AI - Malicious ELF` |
| Sophos | `ATK/Sliver-X` |
| VIPRE | `Gen:Variant.Linux.Sliver.13` |
| ZoneAlarm | `ATK/Sliver-X` |
| alibabacloud | `Trojan:Linux/MalGO.gyf` |

### [4446cd066ec797d90c0a…](https://bazaar.abuse.ch/sample/4446cd066ec797d90c0a6705dea5527a8f47ac484adfa9e000944826974219f1/)

- **Familie:** Mirai
- **Erkannt von:** 27 von 72 Engines (37.5%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:Downloader-BP [Trj]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (27/72):**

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
| DrWeb | `Linux.DownLoader.2270` |
| ESET-NOD32 | `Linux/TrojanDownloader.Agent.IT trojan` |
| Elastic | `Linux.Generic.Threat` |
| F-Secure | `Trojan.TR/LINUX.Downloade.BP` |
| Fortinet | `ELF/Agent.IT!tr` |
| Google | `Detected` |
| Ikarus | `Trojan-Downloader.Linux.Agent` |
| Jiangmin | `Trojan.Linux.emw` |
| Kaspersky | `HEUR:Trojan.Linux.Agent.pm` |
| Microsoft 🛡️ | `Trojan:Linux/Mirai.AT!MTB` |
| Rising | `Backdoor.VShell/Linux!1.1312B (CLASSIC)` |
| SentinelOne | `Static AI - Malicious ELF` |
| Skyhigh | `Downloader-FCQS!13D124205A4D` |
| Sophos | `Linux/Dldr-WW` |
| Tencent | `Trojan.Linux.Downloader.cbh` |
| VBA32 | `Trojan.Elf64.Agent` |
| ZoneAlarm | `Linux/Dldr-WW` |
| alibabacloud | `Backdoor:Linux/Vshell.client.A` |
| huorong | `TrojanDownloader/Linux.Shell.ew` |

### [68784263fe353fcc06b1…](https://bazaar.abuse.ch/sample/68784263fe353fcc06b1ed4b6c286511e8cbcca5570ccdd7e86e3e02a6076af0/)

- **Familie:** QuasarRAT
- **Erkannt von:** 60 von 72 Engines (83.3%)
- **Erkennungsqualität:** ✅ GUT ERKANNT
- **Häufigster Name:** Gen:Variant.Application.Fca.3927
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Gen:Variant.Application.Fca.3927`

**Erkennende Engines (60/72):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Gen:Variant.Application.Fca.3927` |
| APEX | `Malicious` |
| AVG | `MSIL:Quasar-A [Rat]` |
| AhnLab-V3 | `Backdoor/Win32.QuasarRAT.R341693` |
| Antiy-AVL | `Trojan/MSIL.Quasar` |
| Arcabit | `Trojan.Application.Fca.DF57` |
| Avast | `MSIL:Quasar-A [Rat]` |
| Avira | `TR/Quasar.A` |
| BitDefender 🛡️ | `Gen:Variant.Application.Fca.3927` |
| Bkav | `W32.Malware.8F52A783` |
| CAT-QuickHeal | `Trojan.Generic.TRFH927` |
| CTX | `exe.unknown.generic` |
| ClamAV | `Win.Malware.Generic-9883083-0` |
| CrowdStrike | `win/malicious_confidence_100% (W)` |
| Cylance | `Unsafe` |
| DeepInstinct | `MALICIOUS` |
| DrWeb | `BackDoor.Quasar.299` |
| ESET-NOD32 | `MSIL/Agent.CLQ trojan` |
| Elastic | `Windows.Generic.Threat` |
| Emsisoft | `Trojan.Agent (A)` |
| F-Secure | `Trojan.TR/Quasar.A` |
| Fortinet | `MSIL/QuasarRat.BPH!tr` |
| GData | `MSIL.Backdoor.Quasar.A` |
| Google | `Detected` |
| Gridinsoft | `Spy.Win32.Keylogger.dd!n` |
| Ikarus | `Backdoor.QuasarRat` |
| Jiangmin | `Trojan.MSIL.aogzw` |
| K7AntiVirus | `Trojan ( 005b1c021 )` |
| K7GW | `Trojan ( 005690671 )` |
| Kaspersky | `HEUR:Trojan.MSIL.Quasar.gen` |
| Kingsoft | `MSIL.Trojan.Quasar.gen` |
| Lionic | `Trojan.Win32.Quasar.4!c` |
| Malwarebytes | `Backdoor.Quasar` |
| MaxSecure | `Trojan.W32.M230424.Quasar.gen.YR` |
| McAfeeD | `Trojan:Win/QuasarRAT.AA` |
| MicroWorld-eScan | `Gen:Variant.Application.Fca.3927` |
| Microsoft 🛡️ | `Backdoor:MSIL/Quasar!atmn` |
| NANO-Antivirus | `Trojan.Win32.Quasar.lelzaq` |
| Paloalto | `generic.ml` |
| Panda | `Trj/CI.A` |
| Rising | `Backdoor.Quasar!1.E5F1 (CLASSIC)` |
| Sangfor | `Trojan.Win32.Save.a` |
| SentinelOne | `Static AI - Malicious PE` |
| Skyhigh | `Quasar!36E9838B4897` |
| Sophos | `Troj/Quasar-AF` |
| Symantec | `ML.Attribute.HighConfidence` |
| TACHYON | `Backdoor/W32.DN-Agent.3266048.G` |
| Tencent | `Trojan.MSIL.Quasar.ka` |
| TrellixENS | `GenericRXLX-DS!36E9838B4897` |
| TrendMicro | `Backdoor.MSIL.QUASAR.SMTPTPI` |
| TrendMicro-HouseCall | `Backdoor.MSIL.QUASAR.SMTPTPI` |
| VBA32 | `Trojan.MSIL.Quasar.Heur` |
| VIPRE | `Gen:Variant.Application.Fca.3927` |
| Varist | `W32/MSIL_Troj.BTX.gen!Eldorado` |
| VirIT | `Trojan.Win32.MSIL_Heur.B` |
| Webroot | `W32.Trojan.Quasar` |
| Yandex | `Trojan.Agent!nppAeJMJ8BY` |
| ZoneAlarm | `Troj/Quasar-AF` |
| alibabacloud | `Backdoor:MSIL/Quasar.server` |
| huorong | `Trojan/MSIL.Obfuscated.g!crit` |

### [c7937a0589cfc76c51ef…](https://bazaar.abuse.ch/sample/c7937a0589cfc76c51ef46b2f4e5b5d7e3da42bf01740baebe5e3d45c8cb0b88/) ⭐ **WOCHEN-SAMPLE**

- **Familie:** ConnectWise
- **Erkannt von:** 29 von 74 Engines (39.2%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Unwanted-Program ( 005c6d501 )
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Trojan:Win32/Suschil!rfn`

**Erkennende Engines (29/74):**

| Engine | Erkannter Name |
|--------|----------------|
| Antiy-AVL | `RiskWare[RemoteAdmin]/MSIL.ConnectWise` |
| Bkav | `W32.Malware.CE6D6E6` |
| Cylance | `Unsafe` |
| DeepInstinct | `MALICIOUS` |
| ESET-NOD32 | `Win32/RemoteAdmin.ConnectWiseControl.E potentially unsafe application` |
| Elastic | `malicious (high confidence)` |
| Fortinet | `W32/PossibleThreat` |
| GData | `Win32.Trojan.Agent.TQDT4J` |
| Google | `Detected` |
| Ikarus | `PUA.MSIL.ConnectWise` |
| K7AntiVirus | `Unwanted-Program ( 005c6d501 )` |
| K7GW | `Unwanted-Program ( 005c6d501 )` |
| Kingsoft | `Win32.HACKTOOL.RemoteAdmin.v` |
| Lionic | `Trojan.Win32.ConnectWise.4!c` |
| Malwarebytes | `RiskWare.ConnectWise.Abused` |
| Microsoft 🛡️ | `Trojan:Win32/Suschil!rfn` |
| NANO-Antivirus | `Trojan.Win32.Drop.llafhv` |
| Paloalto | `generic.ml` |
| Panda | `Trj/PhxBzA.A` |
| Rising | `Trojan.Generic!8.C3 (CLOUD)` |
| SentinelOne | `Static AI - Suspicious PE` |
| Symantec | `ML.Attribute.HighConfidence` |
| Tencent | `Trojan.Win32.Agent.16004532` |
| TrendMicro-HouseCall | `TROJ_GEN.R002H06K926` |
| VBA32 | `BScope.Riskware.ConnectWise` |
| Varist | `W32/ConnectWise.B.gen!Eldorado` |
| VirIT | `Trojan.Win32.GenusC.IHR` |
| Zillya | `Tool.Convagent.Win32.869` |
| huorong | `HackTool/ConnectWiseControl.i` |


## Top Tags

- **elf** (56×)
- **exe** (27×)
- **Mirai** (13×)
- **Prometei** (12×)
- **Snowlight** (10×)
- **CatStorm** (9×)
- **ClickFix** (6×)
- **cowrie** (6×)
- **honeypot** (6×)
- **AMOS** (5×)
- **Foxveil** (5×)
- **Mach-O** (5×)
- **macho** (5×)
- **macOS** (5×)
- **VShell** (5×)

## Änderungen – 24h-Vergleich

- ↓ **unbekannt** -14 (38→24)
- ↑ **Prometei** +3 (9→12)
- ↑ **Mirai** +4 (7→11)
- neu: **Snowlight** (10)
- neu: **CatStorm** (9)
- neu: **VShell** (5)
- ↓ **SalatStealer** -2 (6→4)
- ↑ **QuasarRAT** +1 (3→4)
- neu: **RevStealer** (3)
- ↑ **CoinMiner** +1 (2→3)
- weg: **Bombay** (war 2)
- weg: **SilentNet** (war 4)
- weg: **njrat** (war 2)

## Änderungen – 7d-Vergleich

- ↓ **unbekannt** -14 (38→24)
- ↑ **Prometei** +6 (6→12)
- ↓ **Mirai** -5 (16→11)
- ↑ **Snowlight** +7 (3→10)
- ↑ **CatStorm** +7 (2→9)
- neu: **VShell** (5)
- ↑ **SalatStealer** +3 (1→4)
- neu: **QuasarRAT** (4)
- neu: **RevStealer** (3)
- ↑ **CoinMiner** +2 (1→3)
- weg: **WARDENStealer** (war 3)
- weg: **EasyShell** (war 5)
- weg: **njrat** (war 2)
- weg: **RemcosRAT** (war 2)
- weg: **FunStealer** (war 3)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 2.752 MB |
| σ Dateigröße | 4.982 MB |
| Ø Risiko-Score | 54.4/100 |
| Ø Klassifikations-Konfidenz | 58.9% |
| Samples mit VT | 5/101 |
| Samples mit MITRE | 21/101 |
| Eindeutige Familien | 21 |
| Eindeutige Tags | 56 |
| Unbekannte Familien | 7 (6.9%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 09:39 | [62cada826858…](https://bazaar.abuse.ch/sample/62cada826858d0ade90120844f2c990e154977e6770c98adef197616e493f9f8/) | `exe` | unbekannt | 38.8 | – | – | 🇺🇸US |
| 09:39 | [9ff18c3aae17…](https://bazaar.abuse.ch/sample/9ff18c3aae17b908684e3f829882b441d21d7bb133aa87b92e4d858ff453b9aa/) | `exe` | SVCStealer | 81.9 | – | – | 🇺🇸US |
| 08:29 | [29c97caee797…](https://bazaar.abuse.ch/sample/29c97caee7977af4a8037b04c63d30cd16368b0c2c6d9ba3ec8f80c1685ce3c5/) | `sh` | unbekannt | 31.4 | – | – | 🇺🇸US |
| 08:13 | [b024ddd7d55b…](https://bazaar.abuse.ch/sample/b024ddd7d55bc3fb510b60c260bdf65f50dc1ad3fad4c2a6d3d5c98fd0446bb3/) | `exe` | RevStealer | 80.7 | – | – | 🌐ES |
| 08:13 | [7a40e04d9f24…](https://bazaar.abuse.ch/sample/7a40e04d9f24e0f0f9d475d90dea738a42890e5fb1eab48299f89d927c5049bb/) | `exe` | RevStealer | 80.7 | – | – | 🌐ES |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 29.11.2026 09:59 UTC*