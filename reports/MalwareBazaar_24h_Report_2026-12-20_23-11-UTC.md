# MalwareBazaar – 20.12.2026 23:11 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `9052573ef6bc5a1d9b49…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **68** |
| Höchster Score | **87.6/100** – 80192b7a193a0742… |
| Häufigste Familie | **Mirai** (57x) |
| Häufigster Typ | **elf** (72x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 5 Samples |
| MITRE gemappt | 61 Samples |
| Ø Dateigröße | 1.30 MB (σ=2.84) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 72 | 71.3%  ██████████████ |
| `exe` | 13 | 12.9%  ██ |
| `sh` | 7 | 6.9%  █ |
| `zip` | 4 | 4.0%   |
| `jar` | 2 | 2.0%   |
| `lnk` | 1 | 1.0%   |
| `rar` | 1 | 1.0%   |
| `bat` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | Mirai | 57 | 56.4% |
| 2 | unbekannt | 21 | 20.8% |
| 3 | VisionBot | 9 | 8.9% |
| 4 | njrat | 2 | 2.0% |
| 5 | RemusStealer | 2 | 2.0% |
| 6 | Prometei | 2 | 2.0% |
| 7 | SilentNet | 2 | 2.0% |
| 8 | Trojan.Generic.41242359 | 1 | 1.0% |
| 9 | VShell | 1 | 1.0% |
| 10 | AveMariaRAT | 1 | 1.0% |
| 11 | RemcosRAT | 1 | 1.0% |
| 12 | Meterpreter | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Botnet/IoT | 57 | 56.4% | 95% |
| Linux-Malware | 14 | 13.9% | 45% |
| Andere / Unbekannt | 10 | 9.9% | 20% |
| Infostealer | 6 | 5.9% | 75% |
| Windows-Malware | 5 | 5.0% | 35% |
| RAT | 4 | 4.0% | 90% |
| Trojaner | 2 | 2.0% | 65% |
| Loader | 1 | 1.0% | 75% |
| Backdoor | 1 | 1.0% | 75% |
| Cryptominer | 1 | 1.0% | 75% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 68 | 67.3% |
| 🟠 HOCH | 4 | 4.0% |
| 🟡 MITTEL | 19 | 18.8% |
| 🟢 NIEDRIG | 10 | 9.9% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [80192b7a193a07…](https://bazaar.abuse.ch/sample/80192b7a193a0742b857ff624c1da473fbd122e582723ffc9618308a3479e987/) | RemcosRAT | RAT | **87.6** | 🔴 KRITISCH | – | – | ? |
| [25fb69ecdd7a6e…](https://bazaar.abuse.ch/sample/25fb69ecdd7a6e6b4ac2c14f4b96610a4dd14efe6f817a712324847ba40bd803/) | njrat | RAT | **87.6** | 🔴 KRITISCH | – | – | ? |
| [cedd03f27f755c…](https://bazaar.abuse.ch/sample/cedd03f27f755c2d6bb3bac1364f14a0168865ac12353c99a08a4151e38b06e0/) | njrat | RAT | **87.6** | 🔴 KRITISCH | – | – | ? |
| [9e51d22a399b6e…](https://bazaar.abuse.ch/sample/9e51d22a399b6e9af5cc93d879b057c51cbec6362819535335295295706d418a/) | Mirai | Botnet/IoT | **84.5** | 🔴 KRITISCH | – | – | ? |
| [885380680c2913…](https://bazaar.abuse.ch/sample/885380680c2913282f7a4a10bd7ccbce805760b1f263f8678302205214dd669f/) | Mirai | Botnet/IoT | **83.5** | 🔴 KRITISCH | – | – | ? |
| [d54ef0c951de4c…](https://bazaar.abuse.ch/sample/d54ef0c951de4c66d65dda46030a7d9da86db9a2f479f525d7fc6d3200d9c1c8/) | Mirai | Botnet/IoT | **83.5** | 🔴 KRITISCH | – | – | ? |
| [1246b813fb5615…](https://bazaar.abuse.ch/sample/1246b813fb5615df1a9a5f4abe35d2c52d5af70cb61271b5581c7ea89a595b66/) | Mirai | Botnet/IoT | **83.3** | 🔴 KRITISCH | – | – | ? |
| [01104bcf095813…](https://bazaar.abuse.ch/sample/01104bcf09581341275124048233b0b07f762d3d0a9c458961a22a14174fa173/) | Mirai | Botnet/IoT | **83.3** | 🔴 KRITISCH | – | – | ? |
| [7d296150243041…](https://bazaar.abuse.ch/sample/7d2961502430417442e43e4cdfda197f78e7ee076e873375215f2ffa8c3100ad/) | Mirai | Botnet/IoT | **83.3** | 🔴 KRITISCH | – | – | ? |
| [61f8477e51b92b…](https://bazaar.abuse.ch/sample/61f8477e51b92bb41cd8d012686c3503c5d0a6df91a1c838d10e252e8289d945/) | Mirai | Botnet/IoT | **83.3** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.0% Erkennungsrate (6805/8401 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.0% | 6805/8401 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.5% | 6508/8401 |
| 6 | Kaspersky | 75.0% | 6303/8400 |
| 7 | Ad-Aware | 75.0% | 3/4 |
| 8 | Google | 71.2% | 5982/8397 |
| 9 | Rising | 68.6% | 5767/8401 |
| 10 | Varist | 66.1% | 5546/8396 |
| 11 | Tencent | 65.1% | 5325/8175 |
| 12 | Tamiza | 64.8% | 70/108 |
| 13 | Avast | 64.7% | 5432/8397 |
| 14 | AVG | 64.7% | 5432/8396 |
| 15 | huorong | 61.1% | 5131/8392 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 82 | 81.2% |
| 🪟 Windows | 14 | 13.9% |
| 📦 Archiv | 3 | 3.0% |
| ❓ Unbekannt | 2 | 2.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 100 | 99.0% |
| MaaS-Loader | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 76 | 75.2% |
| 2 | 🇺🇸 US | 8 | 7.9% |
| 3 | 🇳🇱 NL | 8 | 7.9% |
| 4 | 🇭🇺 HU | 2 | 2.0% |
| 5 | 🇨🇭 CH | 2 | 2.0% |
| 6 | 🌐 DZ | 2 | 2.0% |
| 7 | 🌐 CL | 1 | 1.0% |
| 8 | 🇫🇷 FR | 1 | 1.0% |
| 9 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 61 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 57 |
| Lateral Movement | 57 |
| Command and Control | 3 |
| Collection | 3 |
| Impact | 1 |

<details><summary>80192b7a193a0742b857… – RemcosRAT | 🔴 KRITISCH 87.6/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>25fb69ecdd7a6e6b4ac2… – njrat | 🔴 KRITISCH 87.6/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>cedd03f27f755c2d6bb3… – njrat | 🔴 KRITISCH 87.6/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>9e51d22a399b6e9af5cc… – Mirai | 🔴 KRITISCH 84.5/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>885380680c2913282f7a… – Mirai | 🔴 KRITISCH 83.5/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [69d5cec62b973ca91e3f…](https://bazaar.abuse.ch/sample/69d5cec62b973ca91e3ff84a77e65860f0c1918cda17e8ee55606e633a398ecf/)

- **Familie:** Trojan.Generic.41242359
- **Erkannt von:** 52 von 73 Engines (71.2%)
- **Erkennungsqualität:** ✅ GUT ERKANNT
- **Häufigster Name:** Trojan.Generic.41242359
- **VT-Reputation:** 0
- **Microsoft Defender:** ✓ **JA** – `Trojan.Generic.41242359`

**Erkennende Engines (52/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Trojan.Generic.41242359` |
| AVG | `Win64:MalwareX-gen [Expl]` |
| AhnLab-V3 | `Trojan/Win.MalwareX-gen.R814008` |
| Antiy-AVL | `Trojan[Exploit]/Win32.BypassUAC` |
| Arcabit | `Trojan.Generic.D2754EF7` |
| Avast | `Win64:MalwareX-gen [Expl]` |
| Avira | `EXP/W64.MalwareX` |
| BitDefender 🛡️ | `Trojan.Generic.41242359` |
| CTX | `exe.trojan.generic` |
| CrowdStrike | `win/malicious_confidence_100% (W)` |
| Cylance | `Unsafe` |
| Cynet | `Malicious (score: 99)` |
| DeepInstinct | `MALICIOUS` |
| DrWeb | `Trojan.Siggen37.32772` |
| ESET-NOD32 | `Win64/GenKryptik.HXEW trojan` |
| Elastic | `malicious (high confidence)` |
| Emsisoft | `Trojan.Generic.41242359 (B)` |
| F-Secure | `Exploit.EXP/W64.MalwareX` |
| Fortinet | `W64/GenKryptik.HXEW!tr` |
| GData | `Trojan.Generic.41242359` |
| Google | `Detected` |
| Gridinsoft | `Trojan.Win64.Downloader.sa` |
| Ikarus | `Trojan.Win64.Krypt` |
| K7AntiVirus | `Exploit ( 005cee711 )` |
| K7GW | `Exploit ( 005cee711 )` |
| Kaspersky | `HEUR:Exploit.Win32.BypassUAC.b` |
| Kingsoft | `Win32.Exploit.BypassUAC.b` |
| Lionic | `Trojan.Win32.BypassUAC.3!c` |
| Malwarebytes | `RiskWare.CoinMiner` |
| MaxSecure | `Trojan.Malware.326137207.susgen` |
| McAfeeD | `Trojan:Win/GenericY.LXN` |
| MicroWorld-eScan | `Trojan.Generic.41242359` |
| Microsoft 🛡️ | `Trojan:Win64/BypassUAC.MK!MTB` |
| NANO-Antivirus | `Exploit.Win64.BypassUAC.llgjzg` |
| Paloalto | `generic.ml` |
| Panda | `Trj/CI.A` |
| Rising | `Exploit.BypassUAC!8.87F5 (TFE:5:xxdv445cPpH)` |
| Sangfor | `Exploit.Win64.Bypassuac.Vaz1` |
| SentinelOne | `Static AI - Malicious PE` |
| Sophos | `Mal/Generic-S` |
| Symantec | `ML.Attribute.HighConfidence` |
| Tamiza | `ML:Win64/Generic.T5` |
| Tencent | `Trojan.Win64.UACBypass.16008931` |
| TrellixENS | `Artemis!8C7E95EDF551` |
| TrendMicro | `Trojan.Win32.BYPASSUAC.USBLLC26` |
| TrendMicro-HouseCall | `Trojan.Win32.BYPASSUAC.USBLLC26` |
| VIPRE | `Trojan.Generic.41242359` |
| Varist | `W64/Agent.NRR.gen!Eldorado` |
| Webroot | `Win.Trojan.Gen` |
| Yandex | `Trojan.GenKryptik!OtUEz/GiuP0` |
| alibabacloud | `Exploit:Win/BypassUAC.MH8PHU` |
| huorong | `Trojan/CoinMiner.md` |

### [3888b784fbfc0f8b62be…](https://bazaar.abuse.ch/sample/3888b784fbfc0f8b62beb68c8d3917e48a8d8d8014221b56471511d18eafeea7/)

- **Familie:** Mirai
- **Erkannt von:** 15 von 73 Engines (20.5%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:Mirai-AGE [Trj]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (15/73):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:Mirai-AGE [Trj]` |
| Avast | `ELF:Mirai-AGE [Trj]` |
| Avira | `TR/LINUX.Mirai.AGE` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.Mirai.10456` |
| ESET-NOD32 | `Linux/Mirai.FKD trojan` |
| F-Secure | `Trojan.TR/LINUX.Mirai.AGE` |
| Fortinet | `Linux/Mirai.REAL!tr` |
| Google | `Detected` |
| Kaspersky | `HEUR:Backdoor.Linux.Gafgyt.bj` |
| Microsoft 🛡️ | `DDoS:Linux/Mirai.PA!MTB` |
| Rising | `Backdoor.Mirai/Linux!1.14CD6 (CLASSIC)` |
| Tamiza | `Trojan:Linux/IotBotnet.T3` |
| Tencent | `Trojan.Linux.Mirai.Wj0ra` |
| huorong | `Trojan/Linux.Mirai.q` |

### [885d9611f16d1d2cfcae…](https://bazaar.abuse.ch/sample/885d9611f16d1d2cfcaeb005e109ecd7f0cd46260aeb94ae19acdc47251fc64c/)

- **Familie:** Mirai
- **Erkannt von:** 13 von 73 Engines (17.8%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:Mirai-DNW [Trj]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (13/73):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:Mirai-DNW [Trj]` |
| Avast | `ELF:Mirai-DNW [Trj]` |
| Avast-Mobile | `FileRepMalware [Trj]` |
| DrWeb | `Linux.Mirai.9871` |
| ESET-NOD32 | `Linux/Mirai_AGen.AFV trojan` |
| Fortinet | `ELF/Mirai.FIN!tr` |
| Kaspersky | `HEUR:Backdoor.Linux.Gafgyt.bj` |
| Microsoft 🛡️ | `DDoS:Linux/Mirai.PA!MTB` |
| Rising | `Backdoor.Mirai/Linux!1.14CD6 (CLASSIC)` |
| Sophos | `Mal/Generic-S` |
| Tamiza | `Trojan:Linux/IotBotnet.T3` |
| Tencent | `Trojan.Linux.Mirai.Wj0ra` |
| huorong | `Trojan/Linux.Mirai.q` |

### [00884c3d0df1e52665fa…](https://bazaar.abuse.ch/sample/00884c3d0df1e52665faf0dd3d68b4331f58e42a612363c81644bf986531857d/)

- **Familie:** Mirai
- **Erkannt von:** 13 von 73 Engines (17.8%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:Mirai-DDO [Trj]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (13/73):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:Mirai-DDO [Trj]` |
| Antiy-AVL | `Trojan[Backdoor]/Linux.Mirai` |
| Avast | `ELF:Mirai-DDO [Trj]` |
| Avast-Mobile | `FileRepMalware [Trj]` |
| Avira | `TR/LINUX.Mirai.DDO` |
| Cynet | `Malicious (score: 99)` |
| ESET-NOD32 | `Linux/Mirai_AGen.AHC trojan` |
| F-Secure | `Trojan.TR/LINUX.Mirai.DDO` |
| Google | `Detected` |
| Ikarus | `Trojan.Linux.Mirai` |
| McAfeeD | `Trojan:Linux/Mirai.ERC` |
| Sangfor | `Suspicious.Linux.Save.a` |
| Tamiza | `Backdoor:Linux/Gafgyt.B` |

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

- **elf** (74×)
- **Mirai** (57×)
- **Torii** (44×)
- **honeypot** (31×)
- **exe** (12×)
- **sh** (7×)
- **arm** (7×)
- **VisionBot** (6×)
- **mips** (5×)
- **zip** (4×)
- **RAT** (4×)
- **cowrie** (3×)
- **x86** (3×)
- **stealer** (3×)
- **upx-dec** (3×)

## Änderungen – 24h-Vergleich

- ↑ **Mirai** +19 (38→57)
- ↓ **unbekannt** -25 (46→21)
- ↑ **VisionBot** +4 (5→9)
- neu: **njrat** (2)
- neu: **RemusStealer** (2)
- ↓ **Prometei** -2 (4→2)
- neu: **SilentNet** (2)
- neu: **Trojan.Generic.41242359** (1)
- neu: **VShell** (1)
- neu: **AveMariaRAT** (1)

## Änderungen – 7d-Vergleich

- ↑ **Mirai** +35 (22→57)
- ↓ **unbekannt** -32 (53→21)
- ↑ **njrat** +1 (1→2)
- ↑ **RemusStealer** +1 (1→2)
- ↓ **Prometei** -3 (5→2)
- neu: **SilentNet** (2)
- neu: **Trojan.Generic.41242359** (1)
- neu: **VShell** (1)
- neu: **AveMariaRAT** (1)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 1.298 MB |
| σ Dateigröße | 2.837 MB |
| Ø Risiko-Score | 68.9/100 |
| Ø Klassifikations-Konfidenz | 75.1% |
| Samples mit VT | 5/101 |
| Samples mit MITRE | 61/101 |
| Eindeutige Familien | 13 |
| Eindeutige Tags | 58 |
| Unbekannte Familien | 10 (9.9%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 23:06 | [fe7d212cdd1d…](https://bazaar.abuse.ch/sample/fe7d212cdd1d868fe619fefdae54083feb17e38338c3aab901b2111fafc139e4/) | `elf` | unbekannt | 43.3 | – | – | 🇩🇪DE |
| 23:05 | [9e51d22a399b…](https://bazaar.abuse.ch/sample/9e51d22a399b6e9af5cc93d879b057c51cbec6362819535335295295706d418a/) | `elf` | Mirai | 84.5 | – | – | 🇩🇪DE |
| 22:51 | [16a33a43c6cd…](https://bazaar.abuse.ch/sample/16a33a43c6cde658fbe8c6f5003ed63025fa214a616b379279ac361b3ab08cd2/) | `sh` | unbekannt | 32.4 | – | – | 🇩🇪DE |
| 22:46 | [69d5cec62b97…](https://bazaar.abuse.ch/sample/69d5cec62b973ca91e3ff84a77e65860f0c1918cda17e8ee55606e633a398ecf/) | `exe` | Trojan.Generic.4124235 | 67.1 | 71.2% | ✅ GUT ERKANNT | 🇺🇸US |
| 22:27 | [e655b957499b…](https://bazaar.abuse.ch/sample/e655b957499bcdbffc8ab7640a9765130144c22a5c77b6f9b255c07a3f7066c5/) | `sh` | unbekannt | 32.1 | – | – | 🇩🇪DE |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 20.12.2026 23:11 UTC*