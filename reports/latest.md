# MalwareBazaar – 25.12.2026 23:46 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `93ef52eef6e78c673491…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **59** |
| Höchster Score | **84.4/100** – e2a93070f5771959… |
| Häufigste Familie | **Mirai** (54x) |
| Häufigster Typ | **elf** (83x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 4 Samples |
| MITRE gemappt | 56 Samples |
| Ø Dateigröße | 3.86 MB (σ=10.35) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 83 | 82.2%  ████████████████ |
| `sh` | 6 | 5.9%  █ |
| `exe` | 5 | 5.0%   |
| `zip` | 4 | 4.0%   |
| `apk` | 2 | 2.0%   |
| `ps1` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | Mirai | 54 | 53.5% |
| 2 | unbekannt | 38 | 37.6% |
| 3 | Prometei | 7 | 6.9% |
| 4 | Gafgyt | 1 | 1.0% |
| 5 | njrat | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Botnet/IoT | 56 | 55.4% | 95% |
| Linux-Malware | 26 | 25.7% | 45% |
| Andere / Unbekannt | 7 | 6.9% | 20% |
| Windows-Malware | 3 | 3.0% | 35% |
| Android-Malware | 2 | 2.0% | 45% |
| Infostealer | 2 | 2.0% | 75% |
| RAT | 2 | 2.0% | 85% |
| Loader | 1 | 1.0% | 75% |
| Skript/Dropper | 1 | 1.0% | 35% |
| Trojaner | 1 | 1.0% | 65% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 59 | 58.4% |
| 🟠 HOCH | 3 | 3.0% |
| 🟡 MITTEL | 32 | 31.7% |
| 🟢 NIEDRIG | 7 | 6.9% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [e2a93070f57719…](https://bazaar.abuse.ch/sample/e2a93070f5771959b4a1a4778e0ea9e1bc54fc49dc7d29d7eb9a486c568e2010/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [471285595141d9…](https://bazaar.abuse.ch/sample/471285595141d9f519e996f18c0abec29ebf8c00dd9b87f3235c32b741f28746/) | Mirai | Botnet/IoT | **84.3** | 🔴 KRITISCH | – | – | ? |
| [b6930310342a78…](https://bazaar.abuse.ch/sample/b6930310342a787ca78ae3396a9d771d05598c99f261f690ee955eee5c450c4e/) | Mirai | Botnet/IoT | **84.1** | 🔴 KRITISCH | 6.8% | ⚠️ KAUM ERKANNT | ✗ |
| [ab421359e76ccc…](https://bazaar.abuse.ch/sample/ab421359e76ccc2080cdc08bdc89c3d8e14e6a3eee4f43710c39bb5321448a06/) | Mirai | Botnet/IoT | **83.9** | 🔴 KRITISCH | – | – | ? |
| [235d83d33bc065…](https://bazaar.abuse.ch/sample/235d83d33bc065e413a53df30aeba726dc780d36a5dce689a39b75de2d375a68/) | Mirai | Botnet/IoT | **83.8** | 🔴 KRITISCH | – | – | ? |
| [c524d4eb7784da…](https://bazaar.abuse.ch/sample/c524d4eb7784da6b3ba16322c1e22917f457ed8adb7e94dfc09a39fb4d7373d3/) | Mirai | Botnet/IoT | **83.7** | 🔴 KRITISCH | – | – | ? |
| [4fe7e8d54d249e…](https://bazaar.abuse.ch/sample/4fe7e8d54d249ed8e7f491b4f2c168e6ebb06bfb3d8e6fbe608227f039757318/) | Mirai | Botnet/IoT | **83.6** | 🔴 KRITISCH | – | – | ? |
| [cd02d06f181049…](https://bazaar.abuse.ch/sample/cd02d06f18104988fb6ca82e42c94a218c3bcde39e99873dc0a28b65083e530f/) | Mirai | Botnet/IoT | **83.6** | 🔴 KRITISCH | – | – | ? |
| [fc00ae500d68e4…](https://bazaar.abuse.ch/sample/fc00ae500d68e4fe4de1e98832a9ff2db3b78ff3c7c45a398639bcd755b0e896/) | Mirai | Botnet/IoT | **82.1** | 🔴 KRITISCH | – | – | ? |
| [be307ebd14425c…](https://bazaar.abuse.ch/sample/be307ebd14425cf6fc86c8f54bf9ea3e5e83f095ade26a9dbeba3c02cbb19ba5/) | Mirai | Botnet/IoT | **82.1** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.0% Erkennungsrate (6865/8474 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.0% | 6865/8474 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.4% | 6561/8474 |
| 6 | Ad-Aware | 75.0% | 3/4 |
| 7 | Kaspersky | 74.8% | 6338/8473 |
| 8 | Google | 71.3% | 6036/8470 |
| 9 | Rising | 68.6% | 5814/8474 |
| 10 | Varist | 66.0% | 5591/8469 |
| 11 | Tencent | 65.0% | 5362/8248 |
| 12 | Tamiza | 64.8% | 116/179 |
| 13 | Avast | 64.7% | 5476/8470 |
| 14 | AVG | 64.7% | 5476/8469 |
| 15 | huorong | 61.1% | 5175/8465 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 90 | 89.1% |
| 🪟 Windows | 6 | 5.9% |
| 📦 Archiv | 3 | 3.0% |
| 🤖 Android | 2 | 2.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 98 | 97.0% |
| APK-Sideloading | 2 | 2.0% |
| MaaS-Loader | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 85 | 84.2% |
| 2 | 🇺🇸 US | 5 | 5.0% |
| 3 | 🇭🇺 HU | 3 | 3.0% |
| 4 | 🇨🇭 CH | 2 | 2.0% |
| 5 | 🇫🇷 FR | 2 | 2.0% |
| 6 | 🇳🇱 NL | 1 | 1.0% |
| 7 | 🇯🇵 JP | 1 | 1.0% |
| 8 | 🇨🇦 CA | 1 | 1.0% |
| 9 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 56 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 55 |
| Lateral Movement | 55 |
| Command and Control | 1 |
| Collection | 1 |

<details><summary>e2a93070f5771959b4a1… – Mirai | 🔴 KRITISCH 84.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>471285595141d9f519e9… – Mirai | 🔴 KRITISCH 84.3/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>b6930310342a787ca78a… – Mirai | 🔴 KRITISCH 84.1/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>ab421359e76ccc2080cd… – Mirai | 🔴 KRITISCH 83.9/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>235d83d33bc065e413a5… – Mirai | 🔴 KRITISCH 83.8/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [6f2d39fbe6a86cdfec67…](https://bazaar.abuse.ch/sample/6f2d39fbe6a86cdfec671a5dd318acfc928ba77421d94a3dcd186dd7c37d13a9/)

- **Familie:** Mirai
- **Erkannt von:** 12 von 74 Engines (16.2%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:Mirai-AJJ [PUP]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (12/74):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:Mirai-AJJ [PUP]` |
| Antiy-AVL | `Trojan/Linux.Mirai` |
| Avast | `ELF:Mirai-AJJ [PUP]` |
| Avira | `PUA/LINUX.Mirai.AJJ` |
| Cynet | `Malicious (score: 99)` |
| F-Secure | `PotentialRisk.PUA/LINUX.Mirai.AJJ` |
| Google | `Detected` |
| Ikarus | `Trojan.Linux.MiraiTR` |
| McAfeeD | `Trojan:Linux/Mirai.ERC` |
| Microsoft 🛡️ | `Trojan:Linux/Mirai.Y!MTB` |
| Sangfor | `Suspicious.Linux.Save.a` |
| Tamiza | `Backdoor:Linux/Gafgyt.B` |

### [61ca746c21c1f81ad3f4…](https://bazaar.abuse.ch/sample/61ca746c21c1f81ad3f4075ff549bbc7fd368d9f69e071742c3b6f0baf5f4196/)

- **Familie:** Prometei
- **Erkannt von:** 28 von 74 Engines (37.8%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Trojan.Linux.Prometei.118
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Trojan:Linux/CoinMiner.MK!MTB`

**Erkennende Engines (28/74):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Trojan.Linux.Prometei.118` |
| AVG | `ELF:Prometei-D [Trj]` |
| Antiy-AVL | `Trojan[Backdoor]/Linux.Prometei` |
| Arcabit | `Trojan.Linux.Prometei.118` |
| Avast | `ELF:Prometei-D [Trj]` |
| Avast-Mobile | `ELF:Prometei-B [Trj]` |
| Avira | `TR/LINUX.Prometei.D` |
| CTX | `elf.trojan.prometei` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.BackDoor.Prometei.12` |
| ESET-NOD32 | `Linux/Prometei.B trojan` |
| Elastic | `Linux.Hacktool.Flooder` |
| Emsisoft | `Trojan.Linux.Prometei.118 (B)` |
| F-Secure | `Trojan.TR/LINUX.Prometei.D` |
| GData | `Trojan.Linux.Prometei.118` |
| Google | `Detected` |
| Ikarus | `Trojan.Linux.Prometei` |
| McAfeeD | `Trojan:Win/Prometei.P` |
| MicroWorld-eScan | `Trojan.Linux.Prometei.118` |
| Microsoft 🛡️ | `Trojan:Linux/CoinMiner.MK!MTB` |
| Rising | `Backdoor.Prometei/Linux!1.DBE7 (CLASSIC)` |
| SentinelOne | `Static AI - Malicious ELF` |
| Skyhigh | `Prometei!39DD2D6CBD59` |
| Tamiza | `Backdoor:Linux/CoinMiner.T1` |
| Tencent | `Backdoor.Linux.Prometei.c` |
| VIPRE | `Trojan.Linux.Prometei.118` |
| Varist | `E64/PrometeiS.C` |
| huorong | `Trojan/Prometei.c` |

### [b6930310342a787ca78a…](https://bazaar.abuse.ch/sample/b6930310342a787ca78ae3396a9d771d05598c99f261f690ee955eee5c450c4e/)

- **Familie:** Mirai
- **Erkannt von:** 5 von 74 Engines (6.8%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** Trojan:Linux/Mirai.ERC
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (5/74):**

| Engine | Erkannter Name |
|--------|----------------|
| Antiy-AVL | `Trojan[Backdoor]/Linux.Mirai` |
| Google | `Detected` |
| Ikarus | `Trojan.Linux.Mirai` |
| McAfeeD | `Trojan:Linux/Mirai.ERC` |
| Tamiza | `Backdoor:Linux/Gafgyt.B` |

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

- **elf** (84×)
- **Mirai** (54×)
- **Torii** (50×)
- **Prometei** (7×)
- **honeypot** (6×)
- **sh** (6×)
- **zip** (4×)
- **exe** (4×)
- **cowrie** (2×)
- **telnet** (2×)
- **apk** (2×)
- **TAJAPPS** (2×)
- **chrome-extension** (2×)
- **infostealer** (2×)
- **meowtool** (2×)

## Änderungen – 24h-Vergleich

- ↑ **Mirai** +22 (32→54)
- ↓ **unbekannt** -18 (56→38)
- ↑ **Prometei** +3 (4→7)
- neu: **Gafgyt** (1)

## Änderungen – 7d-Vergleich

- ↑ **Mirai** +22 (32→54)
- ↓ **unbekannt** -7 (45→38)
- ↑ **Prometei** +1 (6→7)
- neu: **Gafgyt** (1)
- weg: **VisionBot** (war 4)
- weg: **FunStealer** (war 3)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 3.862 MB |
| σ Dateigröße | 10.348 MB |
| Ø Risiko-Score | 65.0/100 |
| Ø Klassifikations-Konfidenz | 72.3% |
| Samples mit VT | 4/101 |
| Samples mit MITRE | 56/101 |
| Eindeutige Familien | 5 |
| Eindeutige Tags | 34 |
| Unbekannte Familien | 7 (6.9%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 23:44 | [fbfc32e74d4a…](https://bazaar.abuse.ch/sample/fbfc32e74d4a468074335cc311e0be87392397b892e4cad137ca0e4766113aa9/) | `elf` | unbekannt | 43.3 | – | – | 🇩🇪DE |
| 23:38 | [4dfc124cd3eb…](https://bazaar.abuse.ch/sample/4dfc124cd3ebd2921e87b04823723cc206ec7da4aa49dd576404b7b3e1513746/) | `elf` | unbekannt | 43.2 | – | – | 🇩🇪DE |
| 23:36 | [e2a93070f577…](https://bazaar.abuse.ch/sample/e2a93070f5771959b4a1a4778e0ea9e1bc54fc49dc7d29d7eb9a486c568e2010/) | `elf` | Mirai | 84.4 | – | – | 🇩🇪DE |
| 23:26 | [471285595141…](https://bazaar.abuse.ch/sample/471285595141d9f519e996f18c0abec29ebf8c00dd9b87f3235c32b741f28746/) | `elf` | Mirai | 84.3 | – | – | 🇺🇸US |
| 23:16 | [f171001c62f6…](https://bazaar.abuse.ch/sample/f171001c62f6002d5f44b7d8b7c14e8b33d6bd80054155a0fa4c146b13294f63/) | `sh` | unbekannt | 32.3 | – | – | 🇩🇪DE |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 25.12.2026 23:46 UTC*