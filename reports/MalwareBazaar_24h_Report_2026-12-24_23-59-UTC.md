# MalwareBazaar – 24.12.2026 23:59 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `93ef52eef6e78c673491…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **25** |
| Höchster Score | **97.6/100** – 425bbd6cf61361cf… |
| Häufigste Familie | **unbekannt** (74x) |
| Häufigster Typ | **elf** (86x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 5 Samples |
| MITRE gemappt | 23 Samples |
| Ø Dateigröße | 8.01 MB (σ=12.56) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 86 | 85.1%  █████████████████ |
| `apk` | 3 | 3.0%   |
| `sh` | 3 | 3.0%   |
| `zip` | 3 | 3.0%   |
| `vbs` | 2 | 2.0%   |
| `iso` | 2 | 2.0%   |
| `dll` | 1 | 1.0%   |
| `exe` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 74 | 73.3% |
| 2 | Mirai | 18 | 17.8% |
| 3 | Prometei | 2 | 2.0% |
| 4 | Agent | 2 | 2.0% |
| 5 | Gafgyt | 1 | 1.0% |
| 6 | WannaCry | 1 | 1.0% |
| 7 | Linux | 1 | 1.0% |
| 8 | DownLoader | 1 | 1.0% |
| 9 | njrat | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Linux-Malware | 60 | 59.4% | 45% |
| Botnet/IoT | 19 | 18.8% | 95% |
| Andere / Unbekannt | 5 | 5.0% | 20% |
| Cryptominer | 5 | 5.0% | 73% |
| Android-Malware | 3 | 3.0% | 45% |
| Skript/Dropper | 2 | 2.0% | 35% |
| Infostealer | 2 | 2.0% | 75% |
| Trojaner | 2 | 2.0% | 65% |
| Ransomware | 1 | 1.0% | 95% |
| Loader | 1 | 1.0% | 65% |
| RAT | 1 | 1.0% | 95% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 25 | 24.8% |
| 🟠 HOCH | 6 | 5.9% |
| 🟡 MITTEL | 65 | 64.4% |
| 🟢 NIEDRIG | 5 | 5.0% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [425bbd6cf61361…](https://bazaar.abuse.ch/sample/425bbd6cf61361cf072a9f745fdbddef6eb433c5d5594dbd1c1020dce1374865/) | WannaCry | Ransomware | **97.6** | 🔴 KRITISCH | – | – | ? |
| [08cc81f5b9e3e7…](https://bazaar.abuse.ch/sample/08cc81f5b9e3e711737fc0e5b254579234ea94602369f27c0019a6cb0e0f05d0/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [3125b26c7fb789…](https://bazaar.abuse.ch/sample/3125b26c7fb789a9056a707375f5ee8e2512202e9ff4364d80328c1c41948352/) | Gafgyt | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [79285f97e2d6a1…](https://bazaar.abuse.ch/sample/79285f97e2d6a18d45fd4225f5f77f11de498e8119bed8fb2b080e7be82582c0/) | Mirai | Botnet/IoT | **84.1** | 🔴 KRITISCH | – | – | ? |
| [2f04dd4f3671de…](https://bazaar.abuse.ch/sample/2f04dd4f3671de02d472910ec027c3bb400dc4b148cd67cfbd7fc78012513f8c/) | Mirai | Botnet/IoT | **83.6** | 🔴 KRITISCH | – | – | ? |
| [818a1f8872f370…](https://bazaar.abuse.ch/sample/818a1f8872f3700f1c51a7027f3e1235de77727a1443299c7842ef56ba82086f/) | Mirai | Botnet/IoT | **83.0** | 🔴 KRITISCH | – | – | ? |
| [5fba5be13f81b3…](https://bazaar.abuse.ch/sample/5fba5be13f81b318cbe202036ac03961705a5737c04156c7737e8dda451528ea/) | Mirai | Botnet/IoT | **82.8** | 🔴 KRITISCH | – | – | ? |
| [68722ef92d742d…](https://bazaar.abuse.ch/sample/68722ef92d742dd17d9e13aebd4664c52cb4d865ba7ba9d58b8e6c0a62e6241f/) | Mirai | Botnet/IoT | **82.8** | 🔴 KRITISCH | – | – | ? |
| [7d43588c4d2a26…](https://bazaar.abuse.ch/sample/7d43588c4d2a2689dc938da96df633ec9a7e31014005cc646716aa74a1b0c32d/) | Mirai | Botnet/IoT | **82.8** | 🔴 KRITISCH | – | – | ? |
| [a28057510a2b0b…](https://bazaar.abuse.ch/sample/a28057510a2b0b541c02e69eab256c4dd0c5642508097a48428e1f685dec8b2b/) | Mirai | Botnet/IoT | **82.8** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.0% Erkennungsrate (6853/8458 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.0% | 6853/8458 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.5% | 6552/8458 |
| 6 | Ad-Aware | 75.0% | 3/4 |
| 7 | Kaspersky | 74.8% | 6329/8457 |
| 8 | Google | 71.3% | 6025/8454 |
| 9 | Rising | 68.6% | 5805/8458 |
| 10 | Varist | 66.0% | 5583/8453 |
| 11 | Tencent | 65.0% | 5353/8232 |
| 12 | Avast | 64.7% | 5466/8454 |
| 13 | AVG | 64.7% | 5466/8453 |
| 14 | Tamiza | 62.6% | 102/163 |
| 15 | huorong | 61.1% | 5165/8449 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 91 | 90.1% |
| 🪟 Windows | 4 | 4.0% |
| 🤖 Android | 3 | 3.0% |
| 📦 Archiv | 3 | 3.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 97 | 96.0% |
| APK-Sideloading | 3 | 3.0% |
| Exploit / N-Day | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 83 | 82.2% |
| 2 | 🇺🇸 US | 5 | 5.0% |
| 3 | 🇭🇺 HU | 4 | 4.0% |
| 4 | 🇨🇿 CZ | 2 | 2.0% |
| 5 | 🇨🇦 CA | 2 | 2.0% |
| 6 | 🇳🇱 NL | 2 | 2.0% |
| 7 | 🌐 MY | 1 | 1.0% |
| 8 | 🇨🇭 CH | 1 | 1.0% |
| 9 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 23 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 18 |
| Lateral Movement | 18 |
| Impact | 4 |
| Command and Control | 1 |
| Collection | 1 |

<details><summary>08cc81f5b9e3e711737f… – Mirai | 🔴 KRITISCH 84.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>79285f97e2d6a18d45fd… – Mirai | 🔴 KRITISCH 84.1/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>2f04dd4f3671de02d472… – Mirai | 🔴 KRITISCH 83.6/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [d0c1106cc5089220dfc7…](https://bazaar.abuse.ch/sample/d0c1106cc5089220dfc7014d699bfc1b86104baeb8378fb58d305ccc3e43f2c0/)

- **Familie:** Linux
- **Erkannt von:** 38 von 75 Engines (50.7%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Application.Linux.Miner.4697185
- **VT-Reputation:** -12
- **Microsoft Defender:** ✓ **JA** – `Application.Linux.Miner.4697185`

**Erkennende Engines (38/75):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Application.Linux.Miner.4697185` |
| AVG | `ELF:Agent-CXA [Trj]` |
| AhnLab-V3 | `CoinMiner/Linux.Agent.30304472` |
| Antiy-AVL | `Trojan/Linux.Multiverze` |
| Arcabit | `Application.Linux.Miner.D47AC61` |
| Avast | `ELF:Agent-CXA [Trj]` |
| Avira | `EXP/ELF.Coinminer.A` |
| BitDefender 🛡️ | `Application.Linux.Miner.4697185` |
| CTX | `elf.trojan.generic` |
| ClamAV | `Unix.Trojan.Miner-9993889-0` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.Siggen.8622` |
| ESET-NOD32 | `Linux/CoinMiner.ABF trojan` |
| Elastic | `Linux.Generic.Threat` |
| Emsisoft | `Application.Linux.Miner.4697185 (B)` |
| F-Secure | `Exploit.EXP/ELF.Coinminer.A` |
| Fortinet | `Riskware/CoinMiner` |
| GData | `Application.Linux.Miner.4697185` |
| Google | `Detected` |
| Jiangmin | `Trojan.Linux.dsm` |
| K7GW | `Trojan ( 0040f1571 )` |
| Kaspersky | `HEUR:Trojan.Linux.Miner.gen` |
| Lionic | `Trojan.Linux.Generic.4!c` |
| McAfeeD | `ti!D0C1106CC508` |
| MicroWorld-eScan | `Application.Linux.Miner.4697185` |
| Microsoft 🛡️ | `Trojan:Linux/Multiverze!rfn` |
| Rising | `Trojan.Agent/Linux!1.13F78 (CLASSIC)` |
| SentinelOne | `Static AI - Malicious ELF` |
| Sophos | `Mal/Generic-S` |
| Symantec | `Trojan.Gen.NPE` |
| Tencent | `Trojan.Linux.Agent.adc` |
| TrendMicro | `TROJ_GEN.R002C0DBE26` |
| TrendMicro-HouseCall | `TROJ_GEN.R002C0DBE26` |
| VBA32 | `Trojan.Linux.Agent` |
| VIPRE | `Application.Linux.Miner.4697185` |
| Varist | `E64/ABMiner.MYTC-8` |
| alibabacloud | `Miner:Linux/CoinMiner.JUO` |
| huorong | `Trojan/Linux.Agent.ca` |

### [fd8d31bcec869e4fd517…](https://bazaar.abuse.ch/sample/fd8d31bcec869e4fd5179c8bfe69c3bdd2bfba72a63dae9b78359fb5f75d1be5/)

- **Familie:** Agent
- **Erkannt von:** 9 von 74 Engines (12.2%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Linux/Flooder.Agent.PH trojan
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (9/74):**

| Engine | Erkannter Name |
|--------|----------------|
| DrWeb | `Linux.DDoS.3453` |
| ESET-NOD32 | `Linux/Flooder.Agent.PH trojan` |
| McAfeeD | `ti!FD8D31BCEC86` |
| Microsoft 🛡️ | `Trojan:Script/Wacatac.B!ml` |
| Rising | `Hacktool.Flooder/Linux!8.137D3 (CLOUD)` |
| Sophos | `Mal/Generic-S` |
| Tencent | `Linux.Trojan.Linux.Agow` |
| alibabacloud | `Trojan:Linux/Flooder.Akgpp` |
| huorong | `Trojan/Linux.Flooder.f!crit` |

### [34299b82d587926d12df…](https://bazaar.abuse.ch/sample/34299b82d587926d12df6d13889bac685ef360e22498d96a4c09b890597b8464/)

- **Familie:** Agent
- **Erkannt von:** 1 von 74 Engines (1.4%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** Linux/Flooder.Agent.PH trojan
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (1/74):**

| Engine | Erkannter Name |
|--------|----------------|
| ESET-NOD32 | `Linux/Flooder.Agent.PH trojan` |

### [180d34af40a0637b65a7…](https://bazaar.abuse.ch/sample/180d34af40a0637b65a74d184bbcd6a0d70d05d6ce4cc7f132cb61eb880af2f3/)

- **Familie:** DownLoader
- **Erkannt von:** 1 von 74 Engines (1.4%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** Linux.DownLoader.3137
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (1/74):**

| Engine | Erkannter Name |
|--------|----------------|
| DrWeb | `Linux.DownLoader.3137` |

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

- **elf** (86×)
- **Mirai** (18×)
- **Torii** (12×)
- **honeypot** (9×)
- **cowrie** (4×)
- **CoinMiner** (4×)
- **xmrig** (4×)
- **apk** (3×)
- **sh** (3×)
- **ssh** (3×)
- **zip** (3×)
- **vbs** (2×)
- **TAJAPPS** (2×)
- **bashlite** (2×)
- **gafgyt** (2×)

## Änderungen – 24h-Vergleich

- ↑ **unbekannt** +21 (53→74)
- ↓ **Mirai** -6 (24→18)
- ↓ **Prometei** -7 (9→2)
- neu: **Agent** (2)
- ↓ **Gafgyt** -2 (3→1)
- neu: **Linux** (1)
- neu: **DownLoader** (1)
- weg: **ConnectWise** (war 2)

## Änderungen – 7d-Vergleich

- ↑ **unbekannt** +30 (44→74)
- ↓ **Mirai** -13 (31→18)
- ↓ **Prometei** -4 (6→2)
- neu: **Agent** (2)
- neu: **Gafgyt** (1)
- neu: **WannaCry** (1)
- neu: **Linux** (1)
- neu: **DownLoader** (1)
- weg: **VisionBot** (war 5)
- weg: **FunStealer** (war 3)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 8.006 MB |
| σ Dateigröße | 12.558 MB |
| Ø Risiko-Score | 52.5/100 |
| Ø Klassifikations-Konfidenz | 56.5% |
| Samples mit VT | 5/101 |
| Samples mit MITRE | 23/101 |
| Eindeutige Familien | 9 |
| Eindeutige Tags | 30 |
| Unbekannte Familien | 5 (5.0%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 23:55 | [59b76c1ce3cf…](https://bazaar.abuse.ch/sample/59b76c1ce3cfd75f6f4151ae74f3f1237e6866ae83f4fe13d739f5416b51ed9c/) | `vbs` | unbekannt | 39.1 | – | – | 🌐CZ |
| 23:53 | [c3453cf46197…](https://bazaar.abuse.ch/sample/c3453cf461979b86056ea396ff98bfb18c7727cdd6f517f3d2fc5b94120f1b2b/) | `apk` | unbekannt | 43.3 | – | – | 🇺🇸US |
| 23:48 | [08cc81f5b9e3…](https://bazaar.abuse.ch/sample/08cc81f5b9e3e711737fc0e5b254579234ea94602369f27c0019a6cb0e0f05d0/) | `elf` | Mirai | 84.4 | – | – | 🇩🇪DE |
| 23:48 | [3125b26c7fb7…](https://bazaar.abuse.ch/sample/3125b26c7fb789a9056a707375f5ee8e2512202e9ff4364d80328c1c41948352/) | `elf` | Gafgyt | 84.4 | – | – | 🇩🇪DE |
| 23:42 | [03237e8f29cb…](https://bazaar.abuse.ch/sample/03237e8f29cb22d538650b9ff02a7bbf4c20350bd10730f2c8cef404591f4fa0/) | `apk` | unbekannt | 43.1 | – | – | 🇺🇸US |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 24.12.2026 23:59 UTC*