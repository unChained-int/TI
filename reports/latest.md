# MalwareBazaar – 27.12.2026 12:51 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `93ef52eef6e78c673491…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **30** |
| Höchster Score | **95.8/100** – 8e0913f4a198cec4… |
| Häufigste Familie | **unbekannt** (67x) |
| Häufigster Typ | **elf** (41x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 5 Samples |
| MITRE gemappt | 23 Samples |
| Ø Dateigröße | 9.00 MB (σ=21.27) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 41 | 40.6%  ████████ |
| `sh` | 29 | 28.7%  █████ |
| `apk` | 17 | 16.8%  ███ |
| `exe` | 11 | 10.9%  ██ |
| `zip` | 2 | 2.0%   |
| `dll` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 67 | 66.3% |
| 2 | Mirai | 22 | 21.8% |
| 3 | Prometei | 3 | 3.0% |
| 4 | WARDENStealer | 2 | 2.0% |
| 5 | WannaCry | 1 | 1.0% |
| 6 | SideLoadMiner | 1 | 1.0% |
| 7 | Shell | 1 | 1.0% |
| 8 | CoinMiner | 1 | 1.0% |
| 9 | LazyWinStealer | 1 | 1.0% |
| 10 | B!ml | 1 | 1.0% |
| 11 | njrat | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Andere / Unbekannt | 29 | 28.7% | 20% |
| Botnet/IoT | 22 | 21.8% | 95% |
| Linux-Malware | 18 | 17.8% | 45% |
| Android-Malware | 16 | 15.8% | 45% |
| Windows-Malware | 4 | 4.0% | 35% |
| Infostealer | 4 | 4.0% | 75% |
| RAT | 2 | 2.0% | 85% |
| Cryptominer | 2 | 2.0% | 75% |
| Trojaner | 2 | 2.0% | 65% |
| Loader | 1 | 1.0% | 75% |
| Ransomware | 1 | 1.0% | 95% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 30 | 29.7% |
| 🟠 HOCH | 4 | 4.0% |
| 🟡 MITTEL | 38 | 37.6% |
| 🟢 NIEDRIG | 29 | 28.7% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [8e0913f4a198ce…](https://bazaar.abuse.ch/sample/8e0913f4a198cec41be6faaa79fdc2edfdc07c54626318734ec11ba672eef913/) | WannaCry | Ransomware | **95.8** | 🔴 KRITISCH | – | – | ? |
| [88fa3b2beb458e…](https://bazaar.abuse.ch/sample/88fa3b2beb458e1070d447f08d20d7e765b9241dc7aedf63acb54e7a9bd4a088/) | Mirai | Botnet/IoT | **84.1** | 🔴 KRITISCH | – | – | ? |
| [c5b510189774d5…](https://bazaar.abuse.ch/sample/c5b510189774d5284ab8178f601b4e879ab5075010455c068155b4cad0d68c33/) | Mirai | Botnet/IoT | **84.1** | 🔴 KRITISCH | – | – | ? |
| [7d7e48eda70db3…](https://bazaar.abuse.ch/sample/7d7e48eda70db3c70102bca7a46b5437cd12c8070e8bc106f93e4f842d33c96f/) | Mirai | Botnet/IoT | **84.1** | 🔴 KRITISCH | – | – | ? |
| [e682091c5d9587…](https://bazaar.abuse.ch/sample/e682091c5d95874277f51bf487627e7d09683b2b94ceb847b62e9d91dd93d407/) | Mirai | Botnet/IoT | **84.1** | 🔴 KRITISCH | – | – | ? |
| [5ccaa95638b67a…](https://bazaar.abuse.ch/sample/5ccaa95638b67a8ce058fbe83e1c8397d125993f8f51307b00e7433fdaecfe8c/) | Mirai | Botnet/IoT | **84.1** | 🔴 KRITISCH | – | – | ? |
| [c8e5af03ff4f77…](https://bazaar.abuse.ch/sample/c8e5af03ff4f77e423430b5ee96171c3e30d4500bb51846cb8846b70f9913444/) | Mirai | Botnet/IoT | **84.1** | 🔴 KRITISCH | – | – | ? |
| [254d31c96d359d…](https://bazaar.abuse.ch/sample/254d31c96d359d0cdbca020380e4eb392558b8e1734ed7ca9e2c87e8af9f9fdb/) | Mirai | Botnet/IoT | **84.1** | 🔴 KRITISCH | – | – | ? |
| [43b3f1b6f79954…](https://bazaar.abuse.ch/sample/43b3f1b6f7995443046d518ad52e86bc4ac5fbd4815d44b1c2bf800f220a398d/) | Mirai | Botnet/IoT | **84.1** | 🔴 KRITISCH | – | – | ? |
| [6f498cbebf3e05…](https://bazaar.abuse.ch/sample/6f498cbebf3e05defd8fc16bb0470bfe56315b4823b2d6ebb046dd6fa98c5987/) | Mirai | Botnet/IoT | **84.1** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.0% Erkennungsrate (6887/8500 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.0% | 6887/8500 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.4% | 6582/8500 |
| 6 | Ad-Aware | 75.0% | 3/4 |
| 7 | Kaspersky | 74.8% | 6357/8499 |
| 8 | Google | 71.3% | 6058/8496 |
| 9 | Rising | 68.6% | 5832/8500 |
| 10 | Tamiza | 67.8% | 139/205 |
| 11 | Varist | 66.0% | 5606/8495 |
| 12 | Tencent | 65.0% | 5380/8274 |
| 13 | Avast | 64.7% | 5497/8496 |
| 14 | AVG | 64.7% | 5497/8495 |
| 15 | huorong | 61.2% | 5194/8491 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 70 | 69.3% |
| 🤖 Android | 17 | 16.8% |
| 🪟 Windows | 12 | 11.9% |
| 📦 Archiv | 2 | 2.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 83 | 82.2% |
| APK-Sideloading | 17 | 16.8% |
| Exploit / N-Day | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇺🇸 US | 56 | 55.4% |
| 2 | 🇩🇪 DE | 27 | 26.7% |
| 3 | 🇳🇱 NL | 6 | 5.9% |
| 4 | 🇨🇭 CH | 4 | 4.0% |
| 5 | 🇪🇸 ES | 3 | 3.0% |
| 6 | 🇫🇷 FR | 2 | 2.0% |
| 7 | 🇷🇺 RU | 1 | 1.0% |
| 8 | 🇭🇺 HU | 1 | 1.0% |
| 9 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 23 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 22 |
| Lateral Movement | 22 |
| Command and Control | 1 |
| Collection | 1 |

<details><summary>88fa3b2beb458e1070d4… – Mirai | 🔴 KRITISCH 84.1/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>c5b510189774d5284ab8… – Mirai | 🔴 KRITISCH 84.1/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>7d7e48eda70db3c70102… – Mirai | 🔴 KRITISCH 84.1/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>e682091c5d95874277f5… – Mirai | 🔴 KRITISCH 84.1/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [883f4bee0afc30fd2d9c…](https://bazaar.abuse.ch/sample/883f4bee0afc30fd2d9cae08843db879da04899e4a1493ce50cfdaee319925e5/)

- **Familie:** Mirai
- **Erkannt von:** 15 von 74 Engines (20.3%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:Mirai-DNV [Trj]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (15/74):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:Mirai-DNV [Trj]` |
| Antiy-AVL | `Trojan/Linux.Mirai.b` |
| Avast | `ELF:Mirai-DNV [Trj]` |
| Avira | `TR/LINUX.Mirai.DNV` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.Mirai.11295` |
| ESET-NOD32 | `Linux/Mirai.FNP trojan` |
| F-Secure | `Trojan.TR/LINUX.Mirai.DNV` |
| Google | `Detected` |
| Ikarus | `Linux.Bot` |
| McAfeeD | `Trojan:Linux/Mirai.EQY` |
| Microsoft 🛡️ | `Backdoor:Linux/Mirai.DA!MTB` |
| Tamiza | `ML:Linux/Generic.T5` |
| Tencent | `Backdoor.Linux.Mirai.tnog` |
| huorong | `Trojan/Linux.Mirai.nf` |

### [9152282b284aeb80e1a0…](https://bazaar.abuse.ch/sample/9152282b284aeb80e1a045ae7646a826de2cf929abea24b55d968bbe49607a15/)

- **Familie:** Mirai
- **Erkannt von:** 33 von 74 Engines (44.6%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Gen:Variant.Linux.Mirai.33
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Gen:Variant.Linux.Mirai.33`

**Erkennende Engines (33/74):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Gen:Variant.Linux.Mirai.33` |
| AVG | `ELF:Flooder-AEM [Trj]` |
| AhnLab-V3 | `Trojan/Linux.Mirai.SE302` |
| Antiy-AVL | `Trojan[Backdoor]/Linux.Gafgyt` |
| Arcabit | `Trojan.Linux.Mirai.33` |
| Avast | `ELF:Flooder-AEM [Trj]` |
| Avast-Mobile | `ELF:Mirai-AQY [Trj]` |
| Avira | `TR/LINUX.Mirai.BYP` |
| BitDefender 🛡️ | `Gen:Variant.Linux.Mirai.33` |
| CTX | `elf.unknown.mirai` |
| ClamAV | `Unix.Trojan.Gafgyt-6981160-0` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.Mirai.9829` |
| ESET-NOD32 | `Linux/Mirai.FMA trojan` |
| Emsisoft | `Gen:Variant.Linux.Mirai.33 (B)` |
| F-Secure | `Trojan.TR/LINUX.Mirai.BYP` |
| GData | `Gen:Variant.Linux.Mirai.33` |
| Google | `Detected` |
| Ikarus | `Trojan.Linux.Mirai` |
| Kaspersky | `HEUR:Trojan.Linux.Agent.xg` |
| Kingsoft | `Linux.Backdoor.elf.2023761` |
| McAfeeD | `Trojan:Script/Mirai.EET` |
| MicroWorld-eScan | `Gen:Variant.Linux.Mirai.33` |
| Microsoft 🛡️ | `Backdoor:Linux/Gafgyt.BA!xp` |
| Rising | `Backdoor.Mirai/Linux!1.14EA5 (CLASSIC)` |
| SentinelOne | `Static AI - Malicious ELF` |
| Tamiza | `Trojan:Linux/IotBotnet.T3` |
| Tencent | `Backdoor.Linux.Mirai.zd` |
| TrendMicro | `Possible_MIRAI.SMLBRA52` |
| TrendMicro-HouseCall | `Possible_MIRAI.SMLBRA52` |
| VIPRE | `Gen:Variant.Linux.Mirai.33` |
| alibabacloud | `DDOS:Linux/Mirai` |
| huorong | `Trojan/Linux.Mirai.f` |

### [b7b0f00a44e5959c37e4…](https://bazaar.abuse.ch/sample/b7b0f00a44e5959c37e4b31c26ac14bdb5f74d018e1fafed1845c6868197f14d/)

- **Familie:** Shell
- **Erkannt von:** 4 von 74 Engines (5.4%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** HEUR:Trojan-Downloader.Shell.Agent.bc
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (4/74):**

| Engine | Erkannter Name |
|--------|----------------|
| Google | `Detected` |
| Kaspersky | `HEUR:Trojan-Downloader.Shell.Agent.bc` |
| Tamiza | `Trojan:Script/MaliciousUrl.T5` |
| Varist | `Unix/Agent.AFS` |

### [c99d90622105575e3b8c…](https://bazaar.abuse.ch/sample/c99d90622105575e3b8c96516e9a734bec24c3da2387b8f221de2c0b7d9f5a30/)

- **Familie:** B!ml
- **Erkannt von:** 2 von 74 Engines (2.7%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** Trojan:Script/Wacatac.B!ml
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (2/74):**

| Engine | Erkannter Name |
|--------|----------------|
| Microsoft 🛡️ | `Trojan:Script/Wacatac.B!ml` |
| Tamiza | `ML:Linux/Generic.T5` |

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

- **elf** (41×)
- **honeypot** (40×)
- **cowrie** (29×)
- **Mirai** (21×)
- **apk** (17×)
- **signed** (12×)
- **TAJAPPS** (12×)
- **exe** (10×)
- **Torii** (9×)
- **ssh** (9×)
- **sh** (7×)
- **upx-dec** (6×)
- **mips** (5×)
- **Prometei** (3×)
- **upx** (3×)

## Änderungen – 24h-Vergleich

- ↑ **unbekannt** +14 (53→67)
- ↓ **Mirai** -7 (29→22)
- neu: **WARDENStealer** (2)
- neu: **WannaCry** (1)
- neu: **SideLoadMiner** (1)
- neu: **Shell** (1)
- neu: **CoinMiner** (1)
- neu: **LazyWinStealer** (1)
- neu: **B!ml** (1)
- weg: **Snowlight** (war 7)

## Änderungen – 7d-Vergleich

- ↑ **unbekannt** +24 (43→67)
- ↓ **Mirai** -16 (38→22)
- ↓ **Prometei** -2 (5→3)
- neu: **WARDENStealer** (2)
- neu: **WannaCry** (1)
- neu: **SideLoadMiner** (1)
- neu: **Shell** (1)
- neu: **CoinMiner** (1)
- neu: **LazyWinStealer** (1)
- neu: **B!ml** (1)
- weg: **VisionBot** (war 2)
- weg: **FunStealer** (war 3)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 9.002 MB |
| σ Dateigröße | 21.273 MB |
| Ø Risiko-Score | 51.7/100 |
| Ø Klassifikations-Konfidenz | 52.1% |
| Samples mit VT | 5/101 |
| Samples mit MITRE | 23/101 |
| Eindeutige Familien | 11 |
| Eindeutige Tags | 39 |
| Unbekannte Familien | 29 (28.7%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 12:44 | [04ba2e316011…](https://bazaar.abuse.ch/sample/04ba2e31601137617cc5cef11a6cdd0c78f0065a7e63d0e70fd312e86851818c/) | `sh` | unbekannt | 32.6 | – | – | 🇺🇸US |
| 12:41 | [dd40c34dc779…](https://bazaar.abuse.ch/sample/dd40c34dc77904c5a5b75abacd06ea20a50dd048065eed7bc83f8fbd56dec996/) | `apk` | unbekannt | 43.2 | – | – | 🇺🇸US |
| 12:41 | [b9cf448c2ea4…](https://bazaar.abuse.ch/sample/b9cf448c2ea46d4e8c9b7838581da0a1fdd8be57bbb74e9c03374fa24b000bf8/) | `apk` | unbekannt | 43.2 | – | – | 🇺🇸US |
| 12:41 | [6ab745ceed54…](https://bazaar.abuse.ch/sample/6ab745ceed54101f10b7169e494348f4fd01b601ae9711cd06dd5f1519a898d4/) | `elf` | Prometei | 43.2 | – | – | 🇺🇸US |
| 12:41 | [66f47fc533db…](https://bazaar.abuse.ch/sample/66f47fc533db760bd6c3b5a1cf511853ee103ee35cd56a6b9bd185ef9e007fb9/) | `apk` | unbekannt | 43.2 | – | – | 🇺🇸US |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 27.12.2026 12:51 UTC*