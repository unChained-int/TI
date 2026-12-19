# MalwareBazaar – 19.12.2026 04:26 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `9052573ef6bc5a1d9b49…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **24** |
| Höchster Score | **87.8/100** – 454bf7f117db95b1… |
| Häufigste Familie | **VisionBot** (25x) |
| Häufigster Typ | **elf** (87x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 5 Samples |
| MITRE gemappt | 21 Samples |
| Ø Dateigröße | 2.33 MB (σ=3.23) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 87 | 86.1%  █████████████████ |
| `exe` | 8 | 7.9%  █ |
| `msi` | 2 | 2.0%   |
| `sh` | 2 | 2.0%   |
| `zip` | 1 | 1.0%   |
| `jar` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | VisionBot | 25 | 24.8% |
| 2 | unbekannt | 22 | 21.8% |
| 3 | Snowlight | 19 | 18.8% |
| 4 | Mirai | 19 | 18.8% |
| 5 | Prometei | 8 | 7.9% |
| 6 | ConnectWise | 3 | 3.0% |
| 7 | Hajime | 1 | 1.0% |
| 8 | CoinMiner | 1 | 1.0% |
| 9 | njrat | 1 | 1.0% |
| 10 | WARDENStealer | 1 | 1.0% |
| 11 | Tofsee | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Linux-Malware | 60 | 59.4% | 45% |
| Botnet/IoT | 24 | 23.8% | 91% |
| Windows-Malware | 6 | 5.9% | 35% |
| Andere / Unbekannt | 4 | 4.0% | 20% |
| Loader | 2 | 2.0% | 65% |
| Trojaner | 2 | 2.0% | 65% |
| Cryptominer | 1 | 1.0% | 75% |
| RAT | 1 | 1.0% | 95% |
| Infostealer | 1 | 1.0% | 75% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 24 | 23.8% |
| 🟠 HOCH | 7 | 6.9% |
| 🟡 MITTEL | 66 | 65.3% |
| 🟢 NIEDRIG | 4 | 4.0% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [454bf7f117db95…](https://bazaar.abuse.ch/sample/454bf7f117db95b19dd0fac2857dc6f9900b95d2c4b22231fe10e912929cc1aa/) | njrat | RAT | **87.8** | 🔴 KRITISCH | – | – | ? |
| [9181ec39741cf6…](https://bazaar.abuse.ch/sample/9181ec39741cf6693ea7a29c99399d9c6c095b1dd2db5dfcea0170add26fc8d1/) | Mirai | Botnet/IoT | **82.8** | 🔴 KRITISCH | – | – | ? |
| [855ff47e9c1256…](https://bazaar.abuse.ch/sample/855ff47e9c1256e252d2d6a313cd4d4ee2a6ce3339309f8e14986c92ae169cd3/) | Mirai | Botnet/IoT | **82.8** | 🔴 KRITISCH | – | – | ? |
| [62cf5b3431cef1…](https://bazaar.abuse.ch/sample/62cf5b3431cef1d1d3bba5b770965f0666adcc4fc08c2d765096054b998684a0/) | Mirai | Botnet/IoT | **82.8** | 🔴 KRITISCH | – | – | ? |
| [cb4d303bfdc130…](https://bazaar.abuse.ch/sample/cb4d303bfdc13019ae9016f22e03509a95c3a7597d6ed944fd863fafce5c2b86/) | Mirai | Botnet/IoT | **82.8** | 🔴 KRITISCH | – | – | ? |
| [8feefe4687d523…](https://bazaar.abuse.ch/sample/8feefe4687d5232b2c128c992a5883c3f023783dae4440b4e45476c4fcfaf6d6/) | Mirai | Botnet/IoT | **82.8** | 🔴 KRITISCH | – | – | ? |
| [cebedf87d04eb0…](https://bazaar.abuse.ch/sample/cebedf87d04eb019ce3ef058b4a72c21000d63a3c9c92a44f3da5ef017daf11e/) | Mirai | Botnet/IoT | **82.8** | 🔴 KRITISCH | – | – | ? |
| [fc1020bdf94bdd…](https://bazaar.abuse.ch/sample/fc1020bdf94bdd4b5b662ec37347c8edcb5b0859e7071c56b1d584616db28c7e/) | Mirai | Botnet/IoT | **82.8** | 🔴 KRITISCH | – | – | ? |
| [6a43b0465ccbb5…](https://bazaar.abuse.ch/sample/6a43b0465ccbb5ad8f482c8bd941dce3da7d95d775702f769994f7f62955c817/) | Mirai | Botnet/IoT | **82.8** | 🔴 KRITISCH | – | – | ? |
| [b5beb70982e409…](https://bazaar.abuse.ch/sample/b5beb70982e4093c3e6957f5761f90be3930c4e2b50b7342c0aab5bb17be3ce4/) | Mirai | Botnet/IoT | **82.8** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.0% Erkennungsrate (6780/8370 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.0% | 6780/8370 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.5% | 6483/8370 |
| 6 | Kaspersky | 75.1% | 6286/8369 |
| 7 | Ad-Aware | 75.0% | 3/4 |
| 8 | Google | 71.2% | 5959/8366 |
| 9 | Rising | 68.6% | 5742/8370 |
| 10 | Varist | 66.1% | 5528/8365 |
| 11 | Tencent | 65.2% | 5310/8144 |
| 12 | Avast | 64.7% | 5414/8366 |
| 13 | AVG | 64.7% | 5414/8365 |
| 14 | Tamiza | 62.8% | 49/78 |
| 15 | huorong | 61.2% | 5114/8361 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 89 | 88.1% |
| 🪟 Windows | 10 | 9.9% |
| 📦 Archiv | 1 | 1.0% |
| ❓ Unbekannt | 1 | 1.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 99 | 98.0% |
| Trojanisierte Software | 2 | 2.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 49 | 48.5% |
| 2 | 🇺🇸 US | 35 | 34.7% |
| 3 | 🇫🇷 FR | 8 | 7.9% |
| 4 | 🇳🇱 NL | 6 | 5.9% |
| 5 | 🇨🇭 CH | 1 | 1.0% |
| 6 | 🇺🇦 UA | 1 | 1.0% |
| 7 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 21 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 20 |
| Lateral Movement | 20 |
| Command and Control | 1 |
| Collection | 1 |

<details><summary>454bf7f117db95b19dd0… – njrat | 🔴 KRITISCH 87.8/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>9181ec39741cf6693ea7… – Mirai | 🔴 KRITISCH 82.8/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>855ff47e9c1256e252d2… – Mirai | 🔴 KRITISCH 82.8/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>62cf5b3431cef1d1d3bb… – Mirai | 🔴 KRITISCH 82.8/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>cb4d303bfdc13019ae90… – Mirai | 🔴 KRITISCH 82.8/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [95046310d0735b6ad14a…](https://bazaar.abuse.ch/sample/95046310d0735b6ad14a6e2fb46c78541543fbf681b57eea3a0cd8504c33200f/)

- **Familie:** Snowlight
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
| TrellixENS | `Downloader-FCSM!87E698C61651` |
| Varist | `E32/Agent.BE.gen!Eldorado` |
| ZoneAlarm | `Linux/Dldr-WW` |
| alibabacloud | `Backdoor:Linux/Vshell.client.A` |
| huorong | `TrojanDownloader/Linux.Agent.ab!crit` |

### [5f2aeb1f39bd6f7cf5c2…](https://bazaar.abuse.ch/sample/5f2aeb1f39bd6f7cf5c2ccda8c3393503dbfcd78dc272461660290f9aab47bd1/)

- **Familie:** Snowlight
- **Erkannt von:** 26 von 73 Engines (35.6%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:Downloader-BP [Trj]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (26/73):**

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
| Varist | `E32/Agent.BE.gen!Eldorado` |
| ZoneAlarm | `Linux/Dldr-WW` |
| alibabacloud | `Backdoor:Linux/Vshell.client.A` |
| huorong | `TrojanDownloader/Linux.Agent.ab!crit` |

### [a156e7c7e54ea96b893b…](https://bazaar.abuse.ch/sample/a156e7c7e54ea96b893bf7e17a2665ddf166a0bda7595c673a7fc3825eda7851/)

- **Familie:** Mirai
- **Erkannt von:** 17 von 73 Engines (23.3%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:Flooder-AEG [Trj]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (17/73):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:Flooder-AEG [Trj]` |
| Antiy-AVL | `Trojan[Backdoor]/Linux.Mirai` |
| Avast | `ELF:Flooder-AEG [Trj]` |
| Avast-Mobile | `ELF:Flooder-AEG [Trj]` |
| Avira | `TR/LINUX.Flooder.AEG` |
| Cynet | `Malicious (score: 99)` |
| Elastic | `Linux.Generic.Threat` |
| F-Secure | `Trojan.TR/LINUX.Flooder.AEG` |
| Fortinet | `Linux/Gafgyt.BAW!tr` |
| Google | `Detected` |
| Ikarus | `Backdoor.Linux.Mirai` |
| McAfeeD | `Trojan:Linux/Mirai.EQQ` |
| Microsoft 🛡️ | `Backdoor:Linux/Mirai.FO!MTB` |
| Rising | `Backdoor.Mirai/Linux!1.11724 (CLASSIC)` |
| Sophos | `Mal/Generic-S` |
| Tamiza | `Backdoor:Linux/VPNFilter.B` |
| Varist | `E32/Mirai.DJ.gen!Camelot` |

### [7317ec7556b436458ed7…](https://bazaar.abuse.ch/sample/7317ec7556b436458ed73b69b5150fc2870601d10783562eb603c4c337e2c52e/)

- **Familie:** VisionBot
- **Erkannt von:** 10 von 73 Engines (13.7%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:Agent-EDB [Trj]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (10/73):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:Agent-EDB [Trj]` |
| Avast | `ELF:Agent-EDB [Trj]` |
| Avast-Mobile | `FileRepMalware [Trj]` |
| DrWeb | `Linux.BackDoor.Vision.161` |
| ESET-NOD32 | `Linux/DDoS.Agent.JR trojan` |
| Kaspersky | `HEUR:Trojan.Linux.Agent.zb` |
| Microsoft 🛡️ | `Trojan:Script/Wacatac.C!ml` |
| Rising | `Backdoor.Mirai/Linux!1.14E0C (CLASSIC)` |
| Tamiza | `Trojan:Linux/IotBotnet.T3` |
| huorong | `Trojan/Linux.Mirai.kx` |

### [9052573ef6bc5a1d9b49…](https://bazaar.abuse.ch/sample/9052573ef6bc5a1d9b490ba350e6cc778e4b8e82507745437d68ce11fa237fba/) ⭐ **WOCHEN-SAMPLE**

- **Familie:** Tofsee
- **Erkannt von:** 32 von 73 Engines (43.8%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Trojan.GenericKD.82590750
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Trojan.GenericKD.82590750`

**Erkennende Engines (32/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Trojan.GenericKD.82590750` |
| APEX | `Malicious` |
| Antiy-AVL | `Trojan/Win32.Ravartar` |
| Arcabit | `Trojan.Generic.D4EC3C1E` |
| BitDefender 🛡️ | `Trojan.GenericKD.82590750` |
| CTX | `exe.trojan.generic` |
| CrowdStrike | `win/malicious_confidence_60% (W)` |
| DeepInstinct | `MALICIOUS` |
| ESET-NOD32 | `Generik.NCOIXEB trojan` |
| Elastic | `malicious (high confidence)` |
| Emsisoft | `Trojan.GenericKD.82590750 (B)` |
| GData | `Win32.Trojan.Agent.USJKU2` |
| Google | `Detected` |
| Gridinsoft | `Trojan.Win32.Agent.cl` |
| Ikarus | `Trojan.SuspectCRC` |
| Kingsoft | `Win32.Troj.ravartar.v` |
| Lionic | `Trojan.Win32.Ravartar.4!c` |
| McAfeeD | `ti!9052573EF6BC` |
| MicroWorld-eScan | `Trojan.GenericKD.82590750` |
| Microsoft 🛡️ | `Trojan:Win32/Ravartar!rfn` |
| Paloalto | `generic.ml` |
| Panda | `Trj/PhxBzA.A` |
| Rising | `Trojan.Undefined!8.1327C (CLOUD)` |
| Sangfor | `Trojan.Win32.Agent.Vxr9` |
| Skyhigh | `BehavesLike.Win32.ObfuscatedPoly.wz` |
| Sophos | `Mal/Generic-S` |
| Symantec | `Trojan.Gen.MBT` |
| TrellixENS | `Artemis!DF37B018C2AC` |
| TrendMicro-HouseCall | `Trojan.Win32.Gen.TL0101LH26ZY` |
| VIPRE | `Trojan.GenericKD.82590750` |
| Varist | `W32/ABTrojan.WEWW-7724` |
| alibabacloud | `Trojan:Win/Generik.NWXA!PC` |


## Top Tags

- **elf** (87×)
- **VisionBot** (24×)
- **Mirai** (20×)
- **Snowlight** (19×)
- **Prometei** (8×)
- **exe** (7×)
- **golang** (7×)
- **Torii** (7×)
- **upx-dec** (6×)
- **upx** (6×)
- **Botnet** (4×)
- **arm** (4×)
- **ConnectWise** (4×)
- **rmm-abuse** (4×)
- **ScreenConnect** (4×)

## Änderungen – 24h-Vergleich

- ↑ **VisionBot** +21 (4→25)
- ↓ **unbekannt** -27 (49→22)
- neu: **Snowlight** (19)
- ↓ **Mirai** -7 (26→19)
- ↑ **Prometei** +2 (6→8)
- neu: **ConnectWise** (3)
- neu: **Hajime** (1)
- ↓ **CoinMiner** -2 (3→1)
- ↓ **njrat** -1 (2→1)
- ↓ **WARDENStealer** -1 (2→1)

## Änderungen – 7d-Vergleich

- ↑ **VisionBot** +16 (9→25)
- ↓ **unbekannt** -31 (53→22)
- ↑ **Snowlight** +18 (1→19)
- ↓ **Mirai** -6 (25→19)
- ↑ **Prometei** +3 (5→8)
- ↑ **ConnectWise** +2 (1→3)
- neu: **Hajime** (1)
- neu: **njrat** (1)
- neu: **WARDENStealer** (1)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 2.327 MB |
| σ Dateigröße | 3.232 MB |
| Ø Risiko-Score | 52.3/100 |
| Ø Klassifikations-Konfidenz | 56.2% |
| Samples mit VT | 5/101 |
| Samples mit MITRE | 21/101 |
| Eindeutige Familien | 11 |
| Eindeutige Tags | 31 |
| Unbekannte Familien | 4 (4.0%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 04:24 | [c7272e56a308…](https://bazaar.abuse.ch/sample/c7272e56a30802a26a923df4fed31bdf508495ba0d5edc975c6760c44340afea/) | `exe` | unbekannt | 39.1 | – | – | 🇺🇸US |
| 03:37 | [7c126dba9fc7…](https://bazaar.abuse.ch/sample/7c126dba9fc75dfeef69d7967620efa9d314253de4f8fdc43acbb468515bd788/) | `zip` | unbekannt | 32.0 | – | – | 🌐CH |
| 03:34 | [e3244be1b9a1…](https://bazaar.abuse.ch/sample/e3244be1b9a1a41c0af965484f445607f727d81bbeeb1a1b3eb2f84499da0ef3/) | `elf` | unbekannt | 75.3 | – | – | 🇫🇷FR |
| 03:32 | [2b2cb31fe53e…](https://bazaar.abuse.ch/sample/2b2cb31fe53e5ff2314d4d9c133d6937bba0ce5d11f4e5668f0036e3d77b6d9d/) | `elf` | unbekannt | 75.3 | – | – | 🇫🇷FR |
| 02:50 | [965f5dda5fce…](https://bazaar.abuse.ch/sample/965f5dda5fceaf79b22f3201232a3f6465e62c4fd77bda32a73a8f415a3bc7f6/) | `elf` | unbekannt | 74.6 | – | – | 🇫🇷FR |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 19.12.2026 04:26 UTC*