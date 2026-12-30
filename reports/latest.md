# MalwareBazaar – 30.12.2026 05:31 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `93ef52eef6e78c673491…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **61** |
| Höchster Score | **86.9/100** – 3a24e67ba0d07cb8… |
| Häufigste Familie | **unbekannt** (46x) |
| Häufigster Typ | **elf** (64x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 5 Samples |
| MITRE gemappt | 43 Samples |
| Ø Dateigröße | 3.92 MB (σ=8.16) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 64 | 63.4%  ████████████ |
| `apk` | 15 | 14.9%  ██ |
| `sh` | 10 | 9.9%  █ |
| `exe` | 8 | 7.9%  █ |
| `macho` | 3 | 3.0%   |
| `zip` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 46 | 45.5% |
| 2 | Mirai | 42 | 41.6% |
| 3 | Snowlight | 5 | 5.0% |
| 4 | Prometei | 3 | 3.0% |
| 5 | Linux/Dldr-WW | 1 | 1.0% |
| 6 | C | 1 | 1.0% |
| 7 | SNOWLIGHT | 1 | 1.0% |
| 8 | RevStealer | 1 | 1.0% |
| 9 | njrat | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Botnet/IoT | 42 | 41.6% | 95% |
| Linux-Malware | 22 | 21.8% | 45% |
| RAT | 16 | 15.8% | 76% |
| Andere / Unbekannt | 9 | 8.9% | 20% |
| Windows-Malware | 6 | 5.9% | 35% |
| Loader | 3 | 3.0% | 72% |
| Post-Exploitation | 2 | 2.0% | 75% |
| Infostealer | 1 | 1.0% | 75% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 61 | 60.4% |
| 🟠 HOCH | 3 | 3.0% |
| 🟡 MITTEL | 28 | 27.7% |
| 🟢 NIEDRIG | 9 | 8.9% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [3a24e67ba0d07c…](https://bazaar.abuse.ch/sample/3a24e67ba0d07cb8bdaab173baca9a2e37cacc8509337944cb14bf32e4d8d006/) | unbekannt | Post-Exploitat | **86.9** | 🔴 KRITISCH | – | – | ? |
| [5ec54b9c147715…](https://bazaar.abuse.ch/sample/5ec54b9c1477152cbba83fa2b698122f6568368c268917ae6f738d8d5ff2f557/) | unbekannt | Post-Exploitat | **85.5** | 🔴 KRITISCH | – | – | ? |
| [e55f93870580ef…](https://bazaar.abuse.ch/sample/e55f93870580ef97b7bb3f4f0d94ed19489edda4b1e85bf2a0cd01ee5aa542ed/) | Mirai | Botnet/IoT | **84.5** | 🔴 KRITISCH | – | – | ? |
| [e52e73d30fb57f…](https://bazaar.abuse.ch/sample/e52e73d30fb57fdc4f872cb1643859bd9e71d11f20889855888d7251aeb02727/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [d4957549905d81…](https://bazaar.abuse.ch/sample/d4957549905d810fa357b2ef0fa24d60a54a3d11f76f71e6e7ff6763f6edb137/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [c24e35674a71ad…](https://bazaar.abuse.ch/sample/c24e35674a71adcda84aa459c4b88caf6762e4ad2696584e203f395925cde316/) | Mirai | Botnet/IoT | **84.3** | 🔴 KRITISCH | – | – | ? |
| [9f841eaa42b331…](https://bazaar.abuse.ch/sample/9f841eaa42b3313d03c3bfe923dd22dce3a607214d70d74228a02fb57f823fb3/) | Mirai | Botnet/IoT | **84.3** | 🔴 KRITISCH | – | – | ? |
| [74168f5a41d1ba…](https://bazaar.abuse.ch/sample/74168f5a41d1ba61a04a051da84537fafa405332db05c5a2870d4fbe74aa4fb7/) | Mirai | Botnet/IoT | **84.3** | 🔴 KRITISCH | – | – | ? |
| [091ace5fad1013…](https://bazaar.abuse.ch/sample/091ace5fad10134210cbb8b065b58989313360001407091fe7ce73a83dca7be3/) | Mirai | Botnet/IoT | **84.3** | 🔴 KRITISCH | – | – | ? |
| [f081d06550737b…](https://bazaar.abuse.ch/sample/f081d06550737b5a2c5cf61bf20f96d8d9cc9efe567c4630d6397ac4c7cbf0e5/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.0% Erkennungsrate (6915/8539 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.0% | 6915/8539 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.4% | 6605/8539 |
| 6 | Ad-Aware | 75.0% | 3/4 |
| 7 | Kaspersky | 74.7% | 6378/8538 |
| 8 | Google | 71.3% | 6083/8535 |
| 9 | Rising | 68.6% | 5854/8539 |
| 10 | Tamiza | 68.5% | 165/241 |
| 11 | Varist | 65.9% | 5628/8534 |
| 12 | Tencent | 64.9% | 5399/8313 |
| 13 | Avast | 64.6% | 5516/8535 |
| 14 | AVG | 64.6% | 5516/8534 |
| 15 | huorong | 61.1% | 5216/8530 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 75 | 74.3% |
| 🤖 Android | 15 | 14.9% |
| 🪟 Windows | 8 | 7.9% |
| 🍎 macOS | 3 | 3.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 86 | 85.1% |
| APK-Sideloading | 15 | 14.9% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 43 | 42.6% |
| 2 | 🇺🇸 US | 43 | 42.6% |
| 3 | 🌐 MY | 13 | 12.9% |
| 4 | 🇨🇭 CH | 1 | 1.0% |
| 5 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 43 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 42 |
| Lateral Movement | 42 |
| Command and Control | 1 |
| Collection | 1 |

<details><summary>e55f93870580ef97b7bb… – Mirai | 🔴 KRITISCH 84.5/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>e52e73d30fb57fdc4f87… – Mirai | 🔴 KRITISCH 84.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>d4957549905d810fa357… – Mirai | 🔴 KRITISCH 84.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [7caca34c64d966f139a1…](https://bazaar.abuse.ch/sample/7caca34c64d966f139a1caa1cafe5bdbd7adf51ab352832ab5824d493d25c44f/)

- **Familie:** Linux/Dldr-WW
- **Erkannt von:** 28 von 73 Engines (38.4%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Linux/Dldr-WW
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
| Skyhigh | `Downloader-FCQS!9162FEF8AC91` |
| Sophos | `Linux/Dldr-WW` |
| Tamiza | `Backdoor:Linux/VShell.T1` |
| Tencent | `Trojan.Linux.Downloader.cbh` |
| Varist | `E64/Agent.BD.gen!Eldorado` |
| ZoneAlarm | `Linux/Dldr-WW` |
| alibabacloud | `Backdoor:Linux/Vshell.client.A` |
| huorong | `TrojanDownloader/Linux.Agent.bw` |

### [65db5f727f9559ee67e5…](https://bazaar.abuse.ch/sample/65db5f727f9559ee67e558f766a4256c8c983d55f8ee3dfef6fa7274684371a2/)

- **Familie:** Mirai
- **Erkannt von:** 32 von 74 Engines (43.2%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Trojan.Linux.Mirai.39500712
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Trojan.Linux.Mirai.39500712`

**Erkennende Engines (32/74):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Trojan.Linux.Mirai.39500712` |
| AhnLab-V3 | `Trojan/Linux.Truncpx.26372` |
| Antiy-AVL | `Trojan[Backdoor]/Linux.Mirai` |
| Arcabit | `Trojan.Linux.Mirai.D25ABBA8` |
| Avast-Mobile | `ELF:Agent-BCV [Trj]` |
| Avira | `TR/LINUX.Agent.BCV` |
| BitDefender 🛡️ | `Trojan.Linux.Mirai.39500712` |
| CTX | `elf.trojan.mirai` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.Mirai.4873` |
| ESET-NOD32 | `Linux/Mozi.A trojan` |
| Elastic | `Linux.Generic.Threat` |
| Emsisoft | `Trojan.Linux.Mirai.39500712 (B)` |
| F-Secure | `Trojan.TR/LINUX.Agent.BCV` |
| Fortinet | `ELF/Mirai.B!tr` |
| GData | `Trojan.Linux.Mirai.39500712` |
| Google | `Detected` |
| Ikarus | `LINUX.Agent` |
| Jiangmin | `Backdoor.Linux.fiyg` |
| MaxSecure | `Backdoor.WIN32.090621.Linux.Mirai.b.YR` |
| MicroWorld-eScan | `Trojan.Linux.Mirai.39500712` |
| Microsoft 🛡️ | `Backdoor:Linux/Mirai.I!xp` |
| Rising | `Backdoor.Mozi/Linux!1.10195 (CLASSIC)` |
| SentinelOne | `Static AI - Malicious ELF` |
| Tamiza | `ML:Linux/Generic.T5` |
| Tencent | `Backdoor.Linux.Mirai.ck` |
| TrellixENS | `GenericRXMU-XE!60E49CDD2FB4` |
| VBA32 | `Trojan.Linux.Mirai` |
| VIPRE | `Trojan.Linux.Mirai.39500712` |
| VirIT | `Linux.Mirai.HFL` |
| Zillya | `Trojan.Mirai.Linux.74014` |
| huorong | `Trojan/Linux.Agent.cp` |

### [0c6127f3d4ec55748b06…](https://bazaar.abuse.ch/sample/0c6127f3d4ec55748b06b157ca9dd1d21382ce7546e54d4d5bdfe9aa2580d01a/)

- **Familie:** C
- **Erkannt von:** 3 von 74 Engines (4.0%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** SH/Mirai.C.gen!Camelot
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (3/74):**

| Engine | Erkannter Name |
|--------|----------------|
| Google | `Detected` |
| Tamiza | `Trojan:SH/IotBotnetDropper.T3` |
| Varist | `SH/Mirai.C.gen!Camelot` |

### [0ab3441b801ab309cbce…](https://bazaar.abuse.ch/sample/0ab3441b801ab309cbcef56a5b36ef6aa63af1b4a8261f8d964571ba2cb448d1/)

- **Familie:** Mirai
- **Erkannt von:** 18 von 74 Engines (24.3%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:Mirai-SJ [Trj]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (18/74):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:Mirai-SJ [Trj]` |
| Antiy-AVL | `Trojan[Backdoor]/Linux.Mirai` |
| Avast | `ELF:Mirai-SJ [Trj]` |
| Avira | `TR/LINUX.Mirai.SJ` |
| Cynet | `Malicious (score: 99)` |
| ESET-NOD32 | `Linux/Mirai_AGen.AIJ trojan` |
| Elastic | `Linux.Trojan.Mirai` |
| F-Secure | `Trojan.TR/LINUX.Mirai.SJ` |
| Google | `Detected` |
| Ikarus | `Backdoor.Linux.Mirai` |
| Microsoft 🛡️ | `Trojan:Script/Wacatac.B!ml` |
| Rising | `Backdoor.Mirai/Linux!1.14F4B (CLASSIC)` |
| Sangfor | `Suspicious.Linux.Save.a` |
| SentinelOne | `Static AI - Malicious ELF` |
| Tamiza | `Backdoor:Linux/Gafgyt.B` |
| Varist | `E32/Mirai.DH.gen!Eldorado` |
| alibabacloud | `DDOS:Linux/Mirai` |
| huorong | `Trojan/Linux.Mirai.pd` |

### [93ef52eef6e78c673491…](https://bazaar.abuse.ch/sample/93ef52eef6e78c673491e3decdf35a93371a8fdbcfe95815980eef4a64e80440/) ⭐ **WOCHEN-SAMPLE**

- **Familie:** njrat
- **Erkannt von:** 61 von 74 Engines (82.4%)
- **Erkennungsqualität:** ✅ GUT ERKANNT
- **Häufigster Name:** Gen:Heur.MSIL.Krypt.!cdmip!.2
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Gen:Heur.MSIL.Krypt.!cdmip!.2`

**Erkennende Engines (61/74):**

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
| ViRobot | `Trojan.Win.Z.Bladabindi.21504.EIT` |
| VirIT | `Trojan.Win32.MSIL_Heur.A` |
| Webroot | `W32.Malware.gen` |
| Zillya | `Trojan.Bladabindi.Win32.194814` |
| ZoneAlarm | `Troj/MSIL-TMU` |
| alibabacloud | `Trojan:MSIL/Bladabindi.HTZ2XJC` |
| huorong | `Trojan/MSIL.Agent.q` |


## Top Tags

- **elf** (64×)
- **Mirai** (34×)
- **honeypot** (27×)
- **Torii** (22×)
- **apk** (15×)
- **TAJAPPS** (15×)
- **cowrie** (13×)
- **ssh** (12×)
- **RatHat** (11×)
- **sh** (10×)
- **mirai** (8×)
- **vshell** (7×)
- **exe** (7×)
- **Snowlight** (5×)
- **GhostBatRAT** (4×)

## Änderungen – 24h-Vergleich

- ↓ **unbekannt** -18 (64→46)
- ↑ **Mirai** +23 (19→42)
- ↑ **Snowlight** +4 (1→5)
- ↓ **Prometei** -2 (5→3)
- neu: **Linux/Dldr-WW** (1)
- neu: **C** (1)
- neu: **RevStealer** (1)
- ↓ **njrat** -1 (2→1)

## Änderungen – 7d-Vergleich

- ↓ **unbekannt** -3 (49→46)
- ↑ **Mirai** +6 (36→42)
- ↑ **Snowlight** +3 (2→5)
- ↓ **Prometei** -2 (5→3)
- neu: **Linux/Dldr-WW** (1)
- neu: **C** (1)
- neu: **RevStealer** (1)
- ↓ **njrat** -1 (2→1)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 3.919 MB |
| σ Dateigröße | 8.161 MB |
| Ø Risiko-Score | 66.1/100 |
| Ø Klassifikations-Konfidenz | 69.6% |
| Samples mit VT | 5/101 |
| Samples mit MITRE | 43/101 |
| Eindeutige Familien | 9 |
| Eindeutige Tags | 27 |
| Unbekannte Familien | 9 (8.9%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 05:30 | [cfac3e2fc544…](https://bazaar.abuse.ch/sample/cfac3e2fc5444120e32ae1eb269cfdd6b9ac589f52a56bbf5253a3c462db0244/) | `elf` | unbekannt | 43.4 | – | – | 🇩🇪DE |
| 05:29 | [763db75fddf8…](https://bazaar.abuse.ch/sample/763db75fddf8c2c1dec040e16c15b00b807e88a074a951b22049d78a1ffcb091/) | `elf` | unbekannt | 43.4 | – | – | 🇩🇪DE |
| 05:27 | [3a24e67ba0d0…](https://bazaar.abuse.ch/sample/3a24e67ba0d07cb8bdaab173baca9a2e37cacc8509337944cb14bf32e4d8d006/) | `sh` | unbekannt | 86.9 | – | – | 🌐MY |
| 05:24 | [13dfcea6f7d3…](https://bazaar.abuse.ch/sample/13dfcea6f7d3b47f8a09d8305dbfb84dec902daa380c3ea02f1f9e9810180f2a/) | `elf` | Snowlight | 43.3 | – | – | 🇺🇸US |
| 05:24 | [7caca34c64d9…](https://bazaar.abuse.ch/sample/7caca34c64d966f139a1caa1cafe5bdbd7adf51ab352832ab5824d493d25c44f/) | `elf` | Linux/Dldr-WW | 69.3 | 38.4% | 🟡 SCHWACH ERKANNT | 🇺🇸US |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 30.12.2026 05:31 UTC*