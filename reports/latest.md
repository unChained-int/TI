# MalwareBazaar – 24.12.2026 05:22 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `93ef52eef6e78c673491…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **49** |
| Höchster Score | **95.4/100** – 20985abae08885a7… |
| Häufigste Familie | **Mirai** (38x) |
| Häufigster Typ | **elf** (61x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 4 Samples |
| MITRE gemappt | 41 Samples |
| Ø Dateigröße | 6.72 MB (σ=26.47) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 61 | 60.4%  ████████████ |
| `exe` | 26 | 25.7%  █████ |
| `macho` | 5 | 5.0%   |
| `sh` | 5 | 5.0%   |
| `msi` | 2 | 2.0%   |
| `dll` | 1 | 1.0%   |
| `zip` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | Mirai | 38 | 37.6% |
| 2 | unbekannt | 34 | 33.7% |
| 3 | Prometei | 9 | 8.9% |
| 4 | ConnectWise | 5 | 5.0% |
| 5 | SNOWLIGHT | 4 | 4.0% |
| 6 | Snowlight | 2 | 2.0% |
| 7 | MeshAgent | 2 | 2.0% |
| 8 | njrat | 2 | 2.0% |
| 9 | B!ml | 1 | 1.0% |
| 10 | Gafgyt | 1 | 1.0% |
| 11 | OverlordRAT | 1 | 1.0% |
| 12 | WannaCry | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Botnet/IoT | 40 | 39.6% | 94% |
| Windows-Malware | 21 | 20.8% | 35% |
| Linux-Malware | 19 | 18.8% | 45% |
| Andere / Unbekannt | 8 | 7.9% | 20% |
| RAT | 7 | 6.9% | 81% |
| Trojaner | 3 | 3.0% | 68% |
| Loader | 1 | 1.0% | 75% |
| Cryptominer | 1 | 1.0% | 75% |
| Ransomware | 1 | 1.0% | 95% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 49 | 48.5% |
| 🟠 HOCH | 4 | 4.0% |
| 🟡 MITTEL | 40 | 39.6% |
| 🟢 NIEDRIG | 8 | 7.9% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [20985abae08885…](https://bazaar.abuse.ch/sample/20985abae08885a7ec5ceb840b1b01ab8df99d14f3d6b14ac5d4bac86f628807/) | WannaCry | Ransomware | **95.4** | 🔴 KRITISCH | – | – | ? |
| [f23e199be65ecc…](https://bazaar.abuse.ch/sample/f23e199be65ecc67870f9ee8cb769f338c902a8d988901cd6dcb54a1b51a6c7f/) | njrat | RAT | **87.4** | 🔴 KRITISCH | – | – | ? |
| [400800c1b52989…](https://bazaar.abuse.ch/sample/400800c1b529890db18f65f0eb5452c08bcfa86e22a056e33978f2c130d118d4/) | B!ml | Trojaner | **84.6** | 🔴 KRITISCH | 1.4% | ⚠️ KAUM ERKANNT | ✗ |
| [28b64794b578eb…](https://bazaar.abuse.ch/sample/28b64794b578ebdbc202e6f2f857f6183b6f3ea368a49e9b97b7b0af44a7370b/) | Mirai | Botnet/IoT | **84.3** | 🔴 KRITISCH | – | – | ? |
| [dcfd9ba406922b…](https://bazaar.abuse.ch/sample/dcfd9ba406922b9e976c255673a9095657d78dd04ef5b4e8efcbab4006a4a307/) | Mirai | Botnet/IoT | **83.7** | 🔴 KRITISCH | – | – | ? |
| [483a425304695f…](https://bazaar.abuse.ch/sample/483a425304695f8a5156dbd3a4d90dc1c0a99320ddf097fe293d4e6e7da347ec/) | Mirai | Botnet/IoT | **83.6** | 🔴 KRITISCH | – | – | ? |
| [eaafefb5755a9c…](https://bazaar.abuse.ch/sample/eaafefb5755a9cf652ece1fea4835279b7125745cc4336abd51af68ee5587560/) | Gafgyt | Botnet/IoT | **83.6** | 🔴 KRITISCH | – | – | ? |
| [9dd250dbb73c5b…](https://bazaar.abuse.ch/sample/9dd250dbb73c5b3841b6080cb3b3fa6c381292a70c8dcb3a0f5a911eb910fbcb/) | Mirai | Botnet/IoT | **83.6** | 🔴 KRITISCH | – | – | ? |
| [1290685ba93fe0…](https://bazaar.abuse.ch/sample/1290685ba93fe02654496f3008000f212dfa8bc3fcff3aa73442317aff35aaed/) | Mirai | Botnet/IoT | **83.2** | 🔴 KRITISCH | – | – | ? |
| [ce3fff897f8cae…](https://bazaar.abuse.ch/sample/ce3fff897f8caebe3f09a03791badb820b4d61bf5d15bd14853274e370e94af0/) | Mirai | Botnet/IoT | **83.1** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.0% Erkennungsrate (6843/8445 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.0% | 6843/8445 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.5% | 6543/8445 |
| 6 | Ad-Aware | 75.0% | 3/4 |
| 7 | Kaspersky | 74.9% | 6322/8444 |
| 8 | Google | 71.3% | 6019/8441 |
| 9 | Rising | 68.6% | 5797/8445 |
| 10 | Varist | 66.1% | 5577/8440 |
| 11 | Tencent | 65.0% | 5346/8219 |
| 12 | Avast | 64.7% | 5459/8441 |
| 13 | AVG | 64.7% | 5459/8440 |
| 14 | Tamiza | 64.2% | 97/151 |
| 15 | huorong | 61.1% | 5157/8436 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 68 | 67.3% |
| 🪟 Windows | 27 | 26.7% |
| 🍎 macOS | 5 | 5.0% |
| 📦 Archiv | 1 | 1.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 96 | 95.0% |
| MaaS-Loader | 2 | 2.0% |
| Trojanisierte Software | 2 | 2.0% |
| Exploit / N-Day | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 52 | 51.5% |
| 2 | 🇺🇸 US | 23 | 22.8% |
| 3 | 🇫🇷 FR | 10 | 9.9% |
| 4 | 🇨🇦 CA | 7 | 6.9% |
| 5 | 🇯🇵 JP | 3 | 3.0% |
| 6 | 🇳🇱 NL | 2 | 2.0% |
| 7 | 🌐 MY | 2 | 2.0% |
| 8 | 🇨🇭 CH | 1 | 1.0% |
| 9 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 41 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 38 |
| Lateral Movement | 38 |
| Command and Control | 2 |
| Collection | 2 |
| Impact | 1 |

<details><summary>f23e199be65ecc67870f… – njrat | 🔴 KRITISCH 87.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>28b64794b578ebdbc202… – Mirai | 🔴 KRITISCH 84.3/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>dcfd9ba406922b9e976c… – Mirai | 🔴 KRITISCH 83.7/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [400800c1b529890db18f…](https://bazaar.abuse.ch/sample/400800c1b529890db18f65f0eb5452c08bcfa86e22a056e33978f2c130d118d4/)

- **Familie:** B!ml
- **Erkannt von:** 1 von 74 Engines (1.4%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** Trojan:Script/Wacatac.B!ml
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (1/74):**

| Engine | Erkannter Name |
|--------|----------------|
| Microsoft 🛡️ | `Trojan:Script/Wacatac.B!ml` |

### [62fdfa0b71ef9d5c405b…](https://bazaar.abuse.ch/sample/62fdfa0b71ef9d5c405ba99e9ab79344d1c564d37274378c828634b096f7ea38/)

- **Familie:** Mirai
- **Erkannt von:** 33 von 74 Engines (44.6%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Trojan.Linux.Mirai.39504392
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Trojan.Linux.Mirai.39504392`

**Erkennende Engines (33/74):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Trojan.Linux.Mirai.39504392` |
| AVG | `ELF:MiraiDownloader-BF [Drp]` |
| AhnLab-V3 | `Linux/MiraiDown.Exp` |
| Antiy-AVL | `Trojan[Downloader]/Linux.Mirai` |
| Arcabit | `Trojan.Linux.Mirai.D25ACA08` |
| Avast | `ELF:MiraiDownloader-BF [Drp]` |
| Avast-Mobile | `ELF:MiraiDownloader-QZ [Drp]` |
| Avira | `DR/LINUX.MiraiDown.BF` |
| BitDefender 🛡️ | `Trojan.Linux.Mirai.39504392` |
| CTX | `elf.trojan.mirai` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.DownLoader.523` |
| ESET-NOD32 | `Linux/TrojanDownloader.Mirai.AF trojan` |
| Elastic | `Linux.Generic.Threat` |
| Emsisoft | `Trojan.Linux.Mirai.39504392 (B)` |
| F-Secure | `Dropper.DR/LINUX.MiraiDown.BF` |
| Fortinet | `ELF/Mirai.D!tr` |
| GData | `Trojan.Linux.Mirai.39504392` |
| Google | `Detected` |
| Ikarus | `HTML.Bitrep` |
| Kaspersky | `HEUR:Trojan-Downloader.Linux.Mirai.d` |
| MicroWorld-eScan | `Trojan.Linux.Mirai.39504392` |
| Microsoft 🛡️ | `Backdoor:Linux/Mirai.FX!MTB` |
| Skyhigh | `GenericRXLN-BP!E214BAAB81FF` |
| Tamiza | `Trojan:Linux/TinyHttpStager.T3` |
| Tencent | `Trojan.Linux.Trojandownloader.ouxra` |
| TrellixENS | `GenericRXLN-BP!E214BAAB81FF` |
| TrendMicro | `Possible_MIRAIDLOD.SMLBAT5` |
| TrendMicro-HouseCall | `Possible_MIRAIDLOD.SMLBAT5` |
| VIPRE | `Trojan.Linux.Mirai.39504392` |
| Varist | `E32/Agent.FA.gen!Eldorado` |
| VirIT | `Linux.DownLoader.PE` |
| huorong | `Trojan/Linux.Mirai.t` |

### [8909c7c1eedd44bff541…](https://bazaar.abuse.ch/sample/8909c7c1eedd44bff5419f29ba305487e6129199b2c0fbb8a8f6be12cca89d38/)

- **Familie:** Prometei
- **Erkannt von:** 31 von 74 Engines (41.9%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Trojan.Linux.Prometei.118
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Trojan.Linux.Prometei.118`

**Erkennende Engines (31/74):**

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
| McAfeeD | `Trojan:Win/Prometei.P` |
| MicroWorld-eScan | `Trojan.Linux.Prometei.118` |
| Microsoft 🛡️ | `Trojan:Linux/CoinMiner.MK!MTB` |
| Rising | `Backdoor.Prometei/Linux!1.DBE7 (CLASSIC)` |
| SentinelOne | `Static AI - Malicious ELF` |
| Tamiza | `Backdoor:Linux/CoinMiner.T1` |
| Tencent | `Backdoor.Linux.Prometei.c` |
| VIPRE | `Trojan.Linux.Prometei.118` |
| Varist | `E64/PrometeiS.C` |
| huorong | `Trojan/Prometei.c` |

### [93ef52eef6e78c673491…](https://bazaar.abuse.ch/sample/93ef52eef6e78c673491e3decdf35a93371a8fdbcfe95815980eef4a64e80440/) ⭐ **WOCHEN-SAMPLE**

- **Familie:** njrat
- **Erkannt von:** 59 von 74 Engines (79.7%)
- **Erkennungsqualität:** ✅ GUT ERKANNT
- **Häufigster Name:** Gen:Heur.MSIL.Krypt.!cdmip!.2
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Gen:Heur.MSIL.Krypt.!cdmip!.2`

**Erkennende Engines (59/74):**

| Engine | Erkannter Name |
|--------|----------------|
| APEX | `Malicious` |
| AVG | `Win32:MalwareX-gen [Klg]` |
| AhnLab-V3 | `Malware/Win.Reputation.R816169` |
| Antiy-AVL | `Trojan/MSIL.Bladabindi` |
| Arcabit | `Trojan.MSIL.Krypt.!cdmip!.2` |
| Avast | `Win32:MalwareX-gen [Klg]` |
| Avira | `TR/Dropper.Gen` |
| BitDefender 🛡️ | `Gen:Heur.MSIL.Krypt.!cdmip!.2` |
| Bkav | `W32.Malware.803B3CCC` |
| CAT-QuickHeal | `Trojan.MsilFC.S26036257` |
| CTX | `exe.unknown.msil` |
| CrowdStrike | `win/malicious_confidence_100% (W)` |
| Cylance | `Unsafe` |
| DeepInstinct | `MALICIOUS` |
| DrWeb | `BackDoor.BladabindiNET.10` |
| ESET-NOD32 | `MSIL/Bladabindi.AZ trojan` |
| Elastic | `malicious (high confidence)` |
| Emsisoft | `Gen:Heur.MSIL.Krypt.!cdmip!.2 (B)` |
| F-Secure | `Trojan.TR/Dropper.Gen` |
| Fortinet | `MSIL/MALD2.F963!tr` |
| GData | `Gen:Heur.MSIL.Krypt.!cdmip!.2` |
| Google | `Detected` |
| Gridinsoft | `Ransom.Win32.Bladabindi.sa` |
| Ikarus | `Gen.MSIL.Krypt` |
| K7AntiVirus | `Trojan ( 700000201 )` |
| K7GW | `Trojan ( 700000201 )` |
| Kaspersky | `HEUR:Trojan-Spy.MSIL.KeyLogger.gen` |
| Kingsoft | `malware.kb.c.1000` |
| Lionic | `Trojan.Win32.Bladabindi.l!c` |
| Malwarebytes | `Trojan.MalPack` |
| MaxSecure | `Trojan.W32.251126.NjRAT.c.swat.YR` |
| McAfeeD | `Trojan:Win/Bladabindi.EBA` |
| MicroWorld-eScan | `Gen:Heur.MSIL.Krypt.!cdmip!.2` |
| Microsoft 🛡️ | `Backdoor:MSIL/Bladabindi!atmn` |
| NANO-Antivirus | `Trojan.Win32.KeyLogger.lhiedu` |
| Paloalto | `generic.ml` |
| Panda | `Trj/GdSda.A` |
| Rising | `Backdoor.njRAT!1.9E49 (CLASSIC)` |
| SUPERAntiSpyware | `Trojan.Agent/Generic` |
| Sangfor | `Trojan.Win32.Save.a` |
| SentinelOne | `Static AI - Malicious PE` |
| Skyhigh | `GenericRXKJ-UU!175EEF13A31C` |
| Sophos | `Troj/MSIL-TMU` |
| Symantec | `Backdoor.Ratenjay!gen3` |
| Tamiza | `Backdoor:MSIL/NjRAT.T1` |
| Tencent | `Trojan.Msil.Bladabindi.16009413` |
| Trapmine | `malicious.moderate.ml.score` |
| TrellixENS | `GenericRXKJ-UU!175EEF13A31C` |
| TrendMicro | `Backdoor.MSIL.BLADABINDI.USBLLD26` |
| TrendMicro-HouseCall | `Trojan.Win32.VSX.PE04CAV` |
| VBA32 | `Trojan.MSIL.Bladabindi.Heur` |
| VIPRE | `Gen:Heur.MSIL.Krypt.!cdmip!.2` |
| Varist | `W32/Bladabindi.HK.gen!Eldorado` |
| VirIT | `Trojan.Win32.MSIL_Heur.A` |
| Webroot | `W32.Malware.gen` |
| Zillya | `Trojan.Bladabindi.Win32.194814` |
| ZoneAlarm | `Troj/MSIL-TMU` |
| alibabacloud | `Trojan:MSIL/Bladabindi.HTZ2XJC` |
| huorong | `Trojan/MSIL.Agent.q` |


## Top Tags

- **elf** (61×)
- **Mirai** (38×)
- **Torii** (31×)
- **exe** (26×)
- **Prometei** (9×)
- **honeypot** (7×)
- **macho** (5×)
- **sh** (5×)
- **signed** (5×)
- **ConnectWise** (5×)
- **rmm-abuse** (5×)
- **ScreenConnect** (5×)
- **iot** (4×)
- **kworkerd** (4×)
- **ValleyRAT** (4×)

## Änderungen – 24h-Vergleich

- ↓ **Mirai** -23 (61→38)
- ↑ **unbekannt** +7 (27→34)
- ↑ **Prometei** +2 (7→9)
- neu: **ConnectWise** (5)
- neu: **SNOWLIGHT** (4)
- neu: **Snowlight** (2)
- neu: **MeshAgent** (2)
- ↑ **njrat** +1 (1→2)
- neu: **B!ml** (1)
- neu: **Gafgyt** (1)

## Änderungen – 7d-Vergleich

- ↑ **Mirai** +8 (30→38)
- ↓ **unbekannt** -11 (45→34)
- ↑ **Prometei** +3 (6→9)
- ↑ **ConnectWise** +4 (1→5)
- neu: **SNOWLIGHT** (4)
- ↑ **Snowlight** +1 (1→2)
- neu: **MeshAgent** (2)
- ↑ **njrat** +1 (1→2)
- neu: **B!ml** (1)
- neu: **Gafgyt** (1)
- weg: **VisionBot** (war 6)
- weg: **FunStealer** (war 3)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 6.718 MB |
| σ Dateigröße | 26.469 MB |
| Ø Risiko-Score | 60.4/100 |
| Ø Klassifikations-Konfidenz | 64.8% |
| Samples mit VT | 4/101 |
| Samples mit MITRE | 41/101 |
| Eindeutige Familien | 13 |
| Eindeutige Tags | 57 |
| Unbekannte Familien | 8 (7.9%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 05:03 | [28b64794b578…](https://bazaar.abuse.ch/sample/28b64794b578ebdbc202e6f2f857f6183b6f3ea368a49e9b97b7b0af44a7370b/) | `elf` | Mirai | 84.3 | – | – | 🇩🇪DE |
| 05:00 | [400800c1b529…](https://bazaar.abuse.ch/sample/400800c1b529890db18f65f0eb5452c08bcfa86e22a056e33978f2c130d118d4/) | `elf` | B!ml | 84.6 | 1.4% | ⚠️ KAUM ERKANNT | 🌐CA |
| 04:53 | [4c739908cd1e…](https://bazaar.abuse.ch/sample/4c739908cd1e06a9b6e314664755f93a988a6db360bcd6c2966e38afeaf5e257/) | `exe` | unbekannt | 38.7 | – | – | 🇫🇷FR |
| 04:25 | [16a9810176eb…](https://bazaar.abuse.ch/sample/16a9810176ebfb10a4e7b1f8c78b5293bc9940dae491384cc19cb93574660d6a/) | `macho` | SNOWLIGHT | 31.9 | – | – | 🇺🇸US |
| 04:25 | [418923f0bf54…](https://bazaar.abuse.ch/sample/418923f0bf544e89c97ae2e310aa74a9cdc82c096a25d71242da544d6bf97179/) | `macho` | SNOWLIGHT | 31.9 | – | – | 🇺🇸US |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 24.12.2026 05:22 UTC*