# MalwareBazaar – 27.12.2026 18:45 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `93ef52eef6e78c673491…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **38** |
| Höchster Score | **85.1/100** – ca4a059108fbd1cb… |
| Häufigste Familie | **unbekannt** (52x) |
| Häufigster Typ | **elf** (84x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 4 Samples |
| MITRE gemappt | 33 Samples |
| Ø Dateigröße | 4.08 MB (σ=9.79) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 84 | 83.2%  ████████████████ |
| `sh` | 9 | 8.9%  █ |
| `apk` | 4 | 4.0%   |
| `exe` | 3 | 3.0%   |
| `zip` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 52 | 51.5% |
| 2 | Mirai | 31 | 30.7% |
| 3 | GoDDoSAgent | 4 | 4.0% |
| 4 | CoinMiner | 4 | 4.0% |
| 5 | Gafgyt | 3 | 3.0% |
| 6 | Ngioweb | 2 | 2.0% |
| 7 | Prometei | 1 | 1.0% |
| 8 | ELF:CVE-2021-36260-A [Expl] | 1 | 1.0% |
| 9 | ValleyRAT | 1 | 1.0% |
| 10 | RustyStealer | 1 | 1.0% |
| 11 | njrat | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Linux-Malware | 42 | 41.6% | 45% |
| Botnet/IoT | 38 | 37.6% | 92% |
| Andere / Unbekannt | 8 | 7.9% | 20% |
| Android-Malware | 4 | 4.0% | 45% |
| Cryptominer | 4 | 4.0% | 75% |
| RAT | 2 | 2.0% | 85% |
| Infostealer | 2 | 2.0% | 75% |
| Exploit | 1 | 1.0% | 65% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 38 | 37.6% |
| 🟠 HOCH | 9 | 8.9% |
| 🟡 MITTEL | 46 | 45.5% |
| 🟢 NIEDRIG | 8 | 7.9% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [ca4a059108fbd1…](https://bazaar.abuse.ch/sample/ca4a059108fbd1cbc9f795981638ee322025d62096e6fcb2379c5f64ddeb0c92/) | ValleyRAT | RAT | **85.1** | 🔴 KRITISCH | 2.7% | ⚠️ KAUM ERKANNT | ✗ |
| [c2e9299258435f…](https://bazaar.abuse.ch/sample/c2e9299258435f3a12d4eafe4ec20d4e9f82c726d7cd86a69eb13aa8a3227523/) | Mirai | Botnet/IoT | **84.5** | 🔴 KRITISCH | – | – | ? |
| [bffd015dab1d64…](https://bazaar.abuse.ch/sample/bffd015dab1d647afe9e4825f66f697e4311a9d527abfa20e0bcdda05c1f04b6/) | Mirai | Botnet/IoT | **83.7** | 🔴 KRITISCH | – | – | ? |
| [a32e7ab06f7ccc…](https://bazaar.abuse.ch/sample/a32e7ab06f7ccc310ef4e440f5d73850657fb5531b767adacb9f9ac0ee975ca6/) | Mirai | Botnet/IoT | **83.3** | 🔴 KRITISCH | – | – | ? |
| [d15423c1924489…](https://bazaar.abuse.ch/sample/d15423c1924489c305b6b16ddd338162f36facd7d2af43a1444294c56fe75381/) | Mirai | Botnet/IoT | **83.3** | 🔴 KRITISCH | – | – | ? |
| [d78c0c17d8c5e1…](https://bazaar.abuse.ch/sample/d78c0c17d8c5e140e851408c45ebffcc16dd68139ff07164773899da1bb49a77/) | Mirai | Botnet/IoT | **83.3** | 🔴 KRITISCH | – | – | ? |
| [afd084e87e26f8…](https://bazaar.abuse.ch/sample/afd084e87e26f8c40c5843f8eda6de83b34ccfe1d681a510babcfd92ade973c8/) | Mirai | Botnet/IoT | **83.3** | 🔴 KRITISCH | – | – | ? |
| [611362545de60e…](https://bazaar.abuse.ch/sample/611362545de60ed6e739850603d4684b393c71404bc69197afbb7faa95bf2676/) | Mirai | Botnet/IoT | **83.3** | 🔴 KRITISCH | – | – | ? |
| [146bb252b7759a…](https://bazaar.abuse.ch/sample/146bb252b7759a8d3a9422e2efe822d79e774ae57ff9e7adee21ff2f83fe60d2/) | Mirai | Botnet/IoT | **83.3** | 🔴 KRITISCH | – | – | ? |
| [282e282cc70a32…](https://bazaar.abuse.ch/sample/282e282cc70a3292d03265eb5f80d731c9b96d7aaad15611cfaefb978d6b278a/) | Mirai | Botnet/IoT | **83.3** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.0% Erkennungsrate (6889/8504 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.0% | 6889/8504 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.4% | 6583/8504 |
| 6 | Ad-Aware | 75.0% | 3/4 |
| 7 | Kaspersky | 74.8% | 6358/8503 |
| 8 | Google | 71.3% | 6059/8500 |
| 9 | Rising | 68.6% | 5833/8504 |
| 10 | Tamiza | 67.0% | 140/209 |
| 11 | Varist | 66.0% | 5607/8499 |
| 12 | Tencent | 65.0% | 5381/8278 |
| 13 | Avast | 64.7% | 5499/8500 |
| 14 | AVG | 64.7% | 5499/8499 |
| 15 | huorong | 61.2% | 5195/8495 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 94 | 93.1% |
| 🤖 Android | 4 | 4.0% |
| 🪟 Windows | 3 | 3.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 96 | 95.0% |
| APK-Sideloading | 4 | 4.0% |
| MaaS-Loader | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 85 | 84.2% |
| 2 | 🇺🇸 US | 12 | 11.9% |
| 3 | 🇭🇺 HU | 1 | 1.0% |
| 4 | 🇯🇵 JP | 1 | 1.0% |
| 5 | 🇬🇧 GB | 1 | 1.0% |
| 6 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 33 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 32 |
| Lateral Movement | 32 |
| Command and Control | 1 |
| Collection | 1 |

<details><summary>c2e9299258435f3a12d4… – Mirai | 🔴 KRITISCH 84.5/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>bffd015dab1d647afe9e… – Mirai | 🔴 KRITISCH 83.7/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>a32e7ab06f7ccc310ef4… – Mirai | 🔴 KRITISCH 83.3/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>d15423c1924489c305b6… – Mirai | 🔴 KRITISCH 83.3/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [def6eb8ce4da9d68afc8…](https://bazaar.abuse.ch/sample/def6eb8ce4da9d68afc8453fee9b74c27fe93562a043ba886153368b80dbf358/)

- **Familie:** ELF:CVE-2021-36260-A [Expl]
- **Erkannt von:** 7 von 74 Engines (9.5%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** ELF:CVE-2021-36260-A [Expl]
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (7/74):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:CVE-2021-36260-A [Expl]` |
| Antiy-AVL | `Trojan[Backdoor]/PHP.WebShell.a` |
| Avast | `ELF:CVE-2021-36260-A [Expl]` |
| Avira | `EXP/LINUX.CVE-2021-.A` |
| Cynet | `Malicious (score: 99)` |
| Elastic | `Linux.Exploit.CVE.2022.01388` |
| F-Secure | `Exploit.EXP/LINUX.CVE-2021-.A` |

### [ca4a059108fbd1cbc9f7…](https://bazaar.abuse.ch/sample/ca4a059108fbd1cbc9f795981638ee322025d62096e6fcb2379c5f64ddeb0c92/)

- **Familie:** ValleyRAT
- **Erkannt von:** 2 von 74 Engines (2.7%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** suspicious.low.ml.score
- **VT-Reputation:** -12
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (2/74):**

| Engine | Erkannter Name |
|--------|----------------|
| Trapmine | `suspicious.low.ml.score` |
| Webroot | `W32.Trojan.Gen` |

### [f7d7cb79200fd8f8f115…](https://bazaar.abuse.ch/sample/f7d7cb79200fd8f8f115bf2753d80a01685771c20fab66472c0629abe262ea9c/)

- **Familie:** Mirai
- **Erkannt von:** 2 von 74 Engines (2.7%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** Trojan[Backdoor]/Linux.Mirai
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (2/74):**

| Engine | Erkannter Name |
|--------|----------------|
| Antiy-AVL | `Trojan[Backdoor]/Linux.Mirai` |
| Microsoft 🛡️ | `Trojan:Script/Wacatac.C!ml` |

### [93ef52eef6e78c673491…](https://bazaar.abuse.ch/sample/93ef52eef6e78c673491e3decdf35a93371a8fdbcfe95815980eef4a64e80440/) ⭐ **WOCHEN-SAMPLE**

- **Familie:** njrat
- **Erkannt von:** 60 von 74 Engines (81.1%)
- **Erkennungsqualität:** ✅ GUT ERKANNT
- **Häufigster Name:** Gen:Heur.MSIL.Krypt.!cdmip!.2
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Gen:Heur.MSIL.Krypt.!cdmip!.2`

**Erkennende Engines (60/74):**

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
| ClamAV | `Win.Packed.njRAT-7445143-0` |
| CrowdStrike | `win/malicious_confidence_100% (W)` |
| Cylance | `Unsafe` |
| DeepInstinct | `MALICIOUS` |
| DrWeb | `BackDoor.BladabindiNET.10` |
| ESET-NOD32 | `MSIL/Bladabindi.AZ trojan` |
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
| Kingsoft | `MSIL.Trojan-Spy.KeyLogger.gen` |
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
| ViRobot | `Trojan.Win.Z.Bladabindi.21504.EIT` |
| VirIT | `Trojan.Win32.MSIL_Heur.A` |
| Webroot | `W32.Malware.gen` |
| Zillya | `Trojan.Bladabindi.Win32.194814` |
| ZoneAlarm | `Troj/MSIL-TMU` |
| alibabacloud | `Trojan:MSIL/Bladabindi.HTZ2XJC` |
| huorong | `Trojan/MSIL.Agent.q` |


## Top Tags

- **elf** (84×)
- **Mirai** (31×)
- **Torii** (25×)
- **linuxnet** (6×)
- **honeypot** (4×)
- **apk** (4×)
- **signed** (4×)
- **TAJAPPS** (4×)
- **GoDDoSAgent** (4×)
- **CoinMiner** (4×)
- **cowrie** (3×)
- **sh** (3×)
- **Gafgyt** (3×)
- **exe** (2×)
- **Ngioweb** (2×)

## Änderungen – 24h-Vergleich

- ↓ **unbekannt** -5 (57→52)
- ↑ **Mirai** +6 (25→31)
- neu: **GoDDoSAgent** (4)
- ↑ **CoinMiner** +3 (1→4)
- neu: **Gafgyt** (3)
- neu: **Ngioweb** (2)
- ↓ **Prometei** -2 (3→1)
- neu: **ELF:CVE-2021-36260-A [Expl]** (1)
- neu: **ValleyRAT** (1)
- neu: **RustyStealer** (1)
- weg: **Snowlight** (war 7)

## Änderungen – 7d-Vergleich

- ↑ **unbekannt** +8 (44→52)
- ↓ **Mirai** -6 (37→31)
- neu: **GoDDoSAgent** (4)
- neu: **CoinMiner** (4)
- neu: **Gafgyt** (3)
- neu: **Ngioweb** (2)
- ↓ **Prometei** -4 (5→1)
- neu: **ELF:CVE-2021-36260-A [Expl]** (1)
- neu: **ValleyRAT** (1)
- neu: **RustyStealer** (1)
- weg: **VisionBot** (war 2)
- weg: **FunStealer** (war 3)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 4.076 MB |
| σ Dateigröße | 9.792 MB |
| Ø Risiko-Score | 59.2/100 |
| Ø Klassifikations-Konfidenz | 63.5% |
| Samples mit VT | 4/101 |
| Samples mit MITRE | 33/101 |
| Eindeutige Familien | 11 |
| Eindeutige Tags | 33 |
| Unbekannte Familien | 8 (7.9%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 18:42 | [c2e929925843…](https://bazaar.abuse.ch/sample/c2e9299258435f3a12d4eafe4ec20d4e9f82c726d7cd86a69eb13aa8a3227523/) | `elf` | Mirai | 84.5 | – | – | 🇺🇸US |
| 18:29 | [2d2e4cfb8d23…](https://bazaar.abuse.ch/sample/2d2e4cfb8d23a71da66b5b3bab95b4cc014749f38f9e9c39a64a0357c3869acf/) | `sh` | unbekannt | 32.5 | – | – | 🇩🇪DE |
| 18:27 | [589f647ba1c7…](https://bazaar.abuse.ch/sample/589f647ba1c74782177e71350fec3dde88039f7929ef384e1ea3f8464787c61d/) | `sh` | unbekannt | 32.5 | – | – | 🇩🇪DE |
| 18:10 | [9203662b1790…](https://bazaar.abuse.ch/sample/9203662b17905441cf62daf0a23323044e049e433d32f434d034d3a6a6acd0df/) | `sh` | unbekannt | 32.2 | – | – | 🇺🇸US |
| 18:10 | [e14e78a9db5b…](https://bazaar.abuse.ch/sample/e14e78a9db5bd08a6093a6e34fb895a6a66298aa9bfd3271e1531170582a707c/) | `sh` | unbekannt | 32.2 | – | – | 🇺🇸US |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 27.12.2026 18:45 UTC*