# MalwareBazaar – 22.12.2026 05:57 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `9052573ef6bc5a1d9b49…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **37** |
| Höchster Score | **95.5/100** – 0126be37316ab150… |
| Häufigste Familie | **unbekannt** (55x) |
| Häufigster Typ | **elf** (54x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 4 Samples |
| MITRE gemappt | 30 Samples |
| Ø Dateigröße | 2.96 MB (σ=6.23) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 54 | 53.5%  ██████████ |
| `macho` | 16 | 15.8%  ███ |
| `exe` | 14 | 13.9%  ██ |
| `sh` | 10 | 9.9%  █ |
| `apk` | 5 | 5.0%   |
| `msi` | 1 | 1.0%   |
| `dll` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 55 | 54.5% |
| 2 | Mirai | 26 | 25.7% |
| 3 | Prometei | 10 | 9.9% |
| 4 | Hajime | 3 | 3.0% |
| 5 | njrat | 3 | 3.0% |
| 6 | NanoCore | 1 | 1.0% |
| 7 | Linux | 1 | 1.0% |
| 8 | WannaCry | 1 | 1.0% |
| 9 | Tofsee | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Botnet/IoT | 27 | 26.7% | 94% |
| Linux-Malware | 25 | 24.8% | 45% |
| Loader | 17 | 16.8% | 75% |
| Andere / Unbekannt | 10 | 9.9% | 20% |
| RAT | 7 | 6.9% | 86% |
| Windows-Malware | 6 | 5.9% | 35% |
| Android-Malware | 4 | 4.0% | 45% |
| Trojaner | 3 | 3.0% | 65% |
| Infostealer | 1 | 1.0% | 75% |
| Ransomware | 1 | 1.0% | 95% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 37 | 36.6% |
| 🟠 HOCH | 19 | 18.8% |
| 🟡 MITTEL | 35 | 34.7% |
| 🟢 NIEDRIG | 10 | 9.9% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [0126be37316ab1…](https://bazaar.abuse.ch/sample/0126be37316ab1503dd2b8b8b04a0cdeac3898c9762db907e0be54246c7bfd77/) | WannaCry | Ransomware | **95.5** | 🔴 KRITISCH | – | – | ? |
| [f2b423a3ba5f7f…](https://bazaar.abuse.ch/sample/f2b423a3ba5f7fd8e80c15297d5a264996783bb11379fbb27d5c751e7f7d880a/) | NanoCore | RAT | **88.2** | 🔴 KRITISCH | – | – | ? |
| [5ea1324b98b11a…](https://bazaar.abuse.ch/sample/5ea1324b98b11a04da77625500c2d609c6bb927758814238e2089df6bcbd2f7a/) | njrat | RAT | **88.0** | 🔴 KRITISCH | – | – | ? |
| [bd9fee220d67dd…](https://bazaar.abuse.ch/sample/bd9fee220d67dd83ce7d61f66ffddd402e284f7af9d1eedb5eaa5b0a9903d230/) | njrat | RAT | **86.8** | 🔴 KRITISCH | – | – | ? |
| [cf8de92e1441d5…](https://bazaar.abuse.ch/sample/cf8de92e1441d54275c33fc1ebfd7e4aed8243450abc35fc34f502361688f353/) | njrat | RAT | **86.8** | 🔴 KRITISCH | – | – | ? |
| [77b2bad3ffd222…](https://bazaar.abuse.ch/sample/77b2bad3ffd222566c1dae6c44f0a0ac8a3eb69c6cc5bf394c92b383b1aaf9ea/) | Mirai | Botnet/IoT | **82.4** | 🔴 KRITISCH | – | – | ? |
| [0381f350da1696…](https://bazaar.abuse.ch/sample/0381f350da169612bfd086f68eb1b0136989612f251b05e617d56a60adba7a48/) | Mirai | Botnet/IoT | **81.6** | 🔴 KRITISCH | – | – | ? |
| [73779e0b4f9b3d…](https://bazaar.abuse.ch/sample/73779e0b4f9b3d4d81ccf781746e14e80dcf0112bbd9684981c91669da994033/) | Mirai | Botnet/IoT | **81.6** | 🔴 KRITISCH | – | – | ? |
| [171c5d13c0cd2d…](https://bazaar.abuse.ch/sample/171c5d13c0cd2dfc20fb7eb440e3ccf75562d1392396dfca118bdb02a46d0056/) | Mirai | Botnet/IoT | **81.5** | 🔴 KRITISCH | – | – | ? |
| [eeba0c39363700…](https://bazaar.abuse.ch/sample/eeba0c39363700c2ddb750f97c7240800a9135314543790a88bb88c102a89665/) | Mirai | Botnet/IoT | **81.5** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.0% Erkennungsrate (6820/8419 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.0% | 6820/8419 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.5% | 6523/8419 |
| 6 | Ad-Aware | 75.0% | 3/4 |
| 7 | Kaspersky | 74.9% | 6307/8418 |
| 8 | Google | 71.3% | 5996/8415 |
| 9 | Rising | 68.6% | 5778/8419 |
| 10 | Varist | 66.0% | 5556/8414 |
| 11 | Tencent | 65.1% | 5331/8193 |
| 12 | Avast | 64.7% | 5441/8415 |
| 13 | AVG | 64.7% | 5441/8414 |
| 14 | Tamiza | 62.7% | 79/126 |
| 15 | huorong | 61.1% | 5140/8410 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 64 | 63.4% |
| 🪟 Windows | 16 | 15.8% |
| 🍎 macOS | 16 | 15.8% |
| 🤖 Android | 5 | 5.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 76 | 75.2% |
| MaaS-Loader | 18 | 17.8% |
| APK-Sideloading | 5 | 5.0% |
| Trojanisierte Software | 1 | 1.0% |
| Exploit / N-Day | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 62 | 61.4% |
| 2 | 🇺🇸 US | 20 | 19.8% |
| 3 | 🇳🇱 NL | 5 | 5.0% |
| 4 | 🇦🇹 AT | 5 | 5.0% |
| 5 | 🇯🇵 JP | 5 | 5.0% |
| 6 | 🇸🇪 SE | 1 | 1.0% |
| 7 | 🇨🇦 CA | 1 | 1.0% |
| 8 | 🌐 MY | 1 | 1.0% |
| 9 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 30 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 27 |
| Lateral Movement | 27 |
| Command and Control | 3 |
| Collection | 3 |

<details><summary>5ea1324b98b11a04da77… – njrat | 🔴 KRITISCH 88.0/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>bd9fee220d67dd83ce7d… – njrat | 🔴 KRITISCH 86.8/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>cf8de92e1441d54275c3… – njrat | 🔴 KRITISCH 86.8/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [092409489baa2acf41e3…](https://bazaar.abuse.ch/sample/092409489baa2acf41e31daa73ef534930513b8a8d70ea567e37190ade3ab5eb/)

- **Familie:** Linux
- **Erkannt von:** 7 von 74 Engines (9.5%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** Trojan.Linux.GenericKD.60070025
- **VT-Reputation:** 0
- **Microsoft Defender:** ✓ **JA** – `Trojan.Linux.GenericKD.60070025`

**Erkennende Engines (7/74):**

| Engine | Erkannter Name |
|--------|----------------|
| Antiy-AVL | `RiskWare[RiskTool]/Linux.Portscan` |
| BitDefender 🛡️ | `Trojan.Linux.GenericKD.60070025` |
| CTX | `elf.trojan.generic` |
| Elastic | `Linux.Hacktool.Portscan` |
| Emsisoft | `Trojan.Linux.GenericKD.60070025 (B)` |
| GData | `Trojan.Linux.GenericKD.60070025` |
| MicroWorld-eScan | `Trojan.Linux.GenericKD.60070025` |

### [3fbda6dc73293b53542d…](https://bazaar.abuse.ch/sample/3fbda6dc73293b53542d320911bee6613e91f951be7c027f736d66bc82df9eb1/)

- **Familie:** Prometei
- **Erkannt von:** 34 von 74 Engines (46.0%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Trojan.Linux.Prometei.118
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Trojan.Linux.Prometei.118`

**Erkennende Engines (34/74):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Trojan.Linux.Prometei.118` |
| AVG | `ELF:Prometei-D [Trj]` |
| Antiy-AVL | `Trojan[Backdoor]/Linux.Prometei` |
| Arcabit | `Trojan.Linux.Prometei.118` |
| Avast | `ELF:Prometei-D [Trj]` |
| Avast-Mobile | `ELF:Prometei-B [Trj]` |
| Avira | `TR/LINUX.Prometei.D` |
| BitDefender 🛡️ | `Trojan.Linux.Prometei.118` |
| CTX | `elf.trojan.prometei` |
| ClamAV | `Unix.Trojan.Prometei-10045459-0` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.BackDoor.Prometei.12` |
| ESET-NOD32 | `Linux/Prometei.B trojan` |
| Elastic | `Linux.Hacktool.Flooder` |
| Emsisoft | `Trojan.Linux.Prometei.118 (B)` |
| F-Secure | `Trojan.TR/LINUX.Prometei.D` |
| Fortinet | `Linux/Prometei.B!tr` |
| GData | `Trojan.Linux.Prometei.118` |
| Google | `Detected` |
| Ikarus | `Trojan.Linux.Prometei` |
| Kaspersky | `HEUR:Backdoor.Linux.Prometei.a` |
| Kingsoft | `Linux.Backdoor.Prometei.a` |
| McAfeeD | `Trojan:Win/Prometei.P` |
| MicroWorld-eScan | `Trojan.Linux.Prometei.118` |
| Microsoft 🛡️ | `Trojan:Linux/CoinMiner.MK!MTB` |
| Rising | `Backdoor.Prometei/Linux!1.DBE7 (CLASSIC)` |
| SentinelOne | `Static AI - Malicious ELF` |
| Skyhigh | `Prometei!1818F6EEAECC` |
| Sophos | `Mal/Generic-S` |
| Tamiza | `Backdoor:Linux/CoinMiner.T1` |
| Tencent | `Backdoor.Linux.Prometei.c` |
| VIPRE | `Trojan.Linux.Prometei.118` |
| Varist | `E64/PrometeiS.C` |
| huorong | `Trojan/Prometei.c` |

### [fd14d4d4304df129e063…](https://bazaar.abuse.ch/sample/fd14d4d4304df129e063098e7d5ccd5dfcd35f2ab4a0ad94c2d6d51a4f8f3fdb/)

- **Familie:** Mirai
- **Erkannt von:** 28 von 74 Engines (37.8%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Trojan.Linux.GenericKDZ.788
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Trojan.Linux.Mirai.39504566`

**Erkennende Engines (28/74):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Trojan.Linux.GenericKDZ.788` |
| Antiy-AVL | `Trojan/Linux.Mirai` |
| Arcabit | `Trojan.Linux.Generic.788` |
| Avast-Mobile | `ELF:Mirai-COW [Trj]` |
| Avira | `TR/LINUX.Mirai.COW` |
| BitDefender 🛡️ | `Trojan.Linux.Mirai.39504566` |
| CTX | `elf.trojan.mirai` |
| Cynet | `Malicious (score: 99)` |
| ESET-NOD32 | `Linux/Mirai_AGen.AHC trojan` |
| Elastic | `Linux.Generic.Threat` |
| Emsisoft | `Trojan.Linux.GenericKDZ.788 (B)` |
| F-Secure | `Trojan.TR/LINUX.Mirai.COW` |
| Fortinet | `ELF/Mirai_AGen.AHC!tr` |
| GData | `Trojan.Linux.GenericKDZ.788` |
| Google | `Detected` |
| Ikarus | `Linux.Bot` |
| Lionic | `Trojan.ELF.Mirai.4!c` |
| McAfeeD | `Trojan:Linux/Mirai.ERC` |
| MicroWorld-eScan | `Trojan.Linux.GenericKDZ.788` |
| Microsoft 🛡️ | `Backdoor:Linux/Mirai.CC!xp` |
| Rising | `Backdoor.Mirai/Linux!1.11724 (CLASSIC)` |
| Sangfor | `Suspicious.Linux.Save.a` |
| SentinelOne | `Static AI - Malicious ELF` |
| Sophos | `Mal/Generic-S` |
| Tamiza | `Backdoor:Linux/Gafgyt.B` |
| Tencent | `Linux.Trojan.Linux.Agow` |
| VIPRE | `Trojan.Linux.GenericKDZ.788` |
| huorong | `Trojan/Linux.Mirai.jg` |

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

- **elf** (54×)
- **Mirai** (25×)
- **Torii** (24×)
- **ClickFix** (17×)
- **Foxveil** (16×)
- **loader** (16×)
- **Mach-O** (16×)
- **macho** (16×)
- **macOS** (16×)
- **exe** (13×)
- **sh** (10×)
- **Prometei** (10×)
- **honeypot** (7×)
- **apk** (5×)
- **RAT** (4×)

## Änderungen – 24h-Vergleich

- ↑ **unbekannt** +23 (32→55)
- ↓ **Mirai** -15 (41→26)
- ↑ **Prometei** +8 (2→10)
- neu: **Hajime** (3)
- neu: **njrat** (3)
- neu: **NanoCore** (1)
- neu: **Linux** (1)
- neu: **WannaCry** (1)
- weg: **FunStealer** (war 23)
- weg: **ConnectWise** (war 2)

## Änderungen – 7d-Vergleich

- ↑ **unbekannt** +6 (49→55)
- ↑ **Mirai** +2 (24→26)
- ↑ **Prometei** +5 (5→10)
- neu: **Hajime** (3)
- ↑ **njrat** +2 (1→3)
- neu: **NanoCore** (1)
- neu: **Linux** (1)
- neu: **WannaCry** (1)
- weg: **VisionBot** (war 9)
- weg: **FunStealer** (war 2)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 2.961 MB |
| σ Dateigröße | 6.226 MB |
| Ø Risiko-Score | 60.7/100 |
| Ø Klassifikations-Konfidenz | 64.4% |
| Samples mit VT | 4/101 |
| Samples mit MITRE | 30/101 |
| Eindeutige Familien | 9 |
| Eindeutige Tags | 43 |
| Unbekannte Familien | 10 (9.9%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 05:54 | [1afccb1b062f…](https://bazaar.abuse.ch/sample/1afccb1b062fb0de124b463d8118c73f3dc72d4da71f16e4e296ec581395c8dc/) | `exe` | unbekannt | 75.1 | – | – | 🇺🇸US |
| 05:52 | [b17b059da685…](https://bazaar.abuse.ch/sample/b17b059da685353199fa4cbb9fd42900a107820945e6211bd93ff5143da8b4d0/) | `exe` | unbekannt | 39.0 | – | – | 🇳🇱NL |
| 05:51 | [0dee8daad3f1…](https://bazaar.abuse.ch/sample/0dee8daad3f11fb6e63ab62b936022f78b11be87f600689d9636dff74d1ac9b6/) | `elf` | Hajime | 43.3 | – | – | 🇩🇪DE |
| 05:50 | [46a230a230e3…](https://bazaar.abuse.ch/sample/46a230a230e34329ec69d7840613ec208f694654cbf0befddcb406075df2dd08/) | `exe` | unbekannt | 39.0 | – | – | 🌐AT |
| 05:50 | [ff40bdce7780…](https://bazaar.abuse.ch/sample/ff40bdce7780e6e8277e62ef499217261515e74980985f20864e813f1d887c5b/) | `exe` | unbekannt | 39.0 | – | – | 🌐AT |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 22.12.2026 05:57 UTC*