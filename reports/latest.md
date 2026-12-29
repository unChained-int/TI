# MalwareBazaar – 29.12.2026 23:15 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `93ef52eef6e78c673491…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **61** |
| Höchster Score | **89.1/100** – cde2b4fbf998a3d4… |
| Häufigste Familie | **unbekannt** (62x) |
| Häufigster Typ | **elf** (44x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 5 Samples |
| MITRE gemappt | 32 Samples |
| Ø Dateigröße | 7.24 MB (σ=15.69) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 44 | 43.6%  ████████ |
| `apk` | 23 | 22.8%  ████ |
| `sh` | 14 | 13.9%  ██ |
| `exe` | 12 | 11.9%  ██ |
| `jar` | 5 | 5.0%   |
| `zip` | 1 | 1.0%   |
| `gz` | 1 | 1.0%   |
| `bat` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 62 | 61.4% |
| 2 | Mirai | 28 | 27.7% |
| 3 | Prometei | 4 | 4.0% |
| 4 | njrat | 4 | 4.0% |
| 5 | CoinMiner | 1 | 1.0% |
| 6 | T5 | 1 | 1.0% |
| 7 | Hajime | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Botnet/IoT | 28 | 27.7% | 95% |
| RAT | 24 | 23.8% | 78% |
| Linux-Malware | 16 | 15.8% | 45% |
| Andere / Unbekannt | 10 | 9.9% | 20% |
| Windows-Malware | 7 | 6.9% | 35% |
| Infostealer | 5 | 5.0% | 75% |
| Post-Exploitation | 5 | 5.0% | 75% |
| Android-Malware | 3 | 3.0% | 45% |
| Cryptominer | 1 | 1.0% | 75% |
| Loader | 1 | 1.0% | 75% |
| Skript/Dropper | 1 | 1.0% | 35% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 61 | 60.4% |
| 🟠 HOCH | 4 | 4.0% |
| 🟡 MITTEL | 26 | 25.7% |
| 🟢 NIEDRIG | 10 | 9.9% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [cde2b4fbf998a3…](https://bazaar.abuse.ch/sample/cde2b4fbf998a3d46780ccd0e8df6a9099080196b36d315096357ce447563e61/) | njrat | RAT | **89.1** | 🔴 KRITISCH | – | – | ? |
| [fdeb738601d138…](https://bazaar.abuse.ch/sample/fdeb738601d138794fc6a400f24490d6e4501495e37dc3597b877510e6506fd5/) | njrat | RAT | **89.1** | 🔴 KRITISCH | – | – | ? |
| [f6077a28228d08…](https://bazaar.abuse.ch/sample/f6077a28228d0831271ff22c41cbf66a1c0aad7677cc777c2ebb54c5e1031892/) | njrat | RAT | **89.1** | 🔴 KRITISCH | – | – | ? |
| [23be864ee8764d…](https://bazaar.abuse.ch/sample/23be864ee8764d0a2c78f13926055b1a71c57e86b3ff591f4d2ad26f2e576ce2/) | T5 | Post-Exploitat | **87.6** | 🔴 KRITISCH | 6.8% | ⚠️ KAUM ERKANNT | ✗ |
| [2b493fa1390226…](https://bazaar.abuse.ch/sample/2b493fa1390226095a30ba5a98ca6116e01573abb949be37acdb2b328921230b/) | unbekannt | Post-Exploitat | **85.5** | 🔴 KRITISCH | – | – | ? |
| [908e9d0de2c005…](https://bazaar.abuse.ch/sample/908e9d0de2c005a189f294e2511843254029a8d50825ac2dfe410eba01da89a6/) | unbekannt | Post-Exploitat | **85.4** | 🔴 KRITISCH | – | – | ? |
| [98e0649a878cb3…](https://bazaar.abuse.ch/sample/98e0649a878cb3092db3b83159703e2ff45801bd5509d549f59d2db735349e13/) | unbekannt | Post-Exploitat | **85.3** | 🔴 KRITISCH | – | – | ? |
| [45a51f0777ca42…](https://bazaar.abuse.ch/sample/45a51f0777ca42cc478bdb51467e2f0b31f343f98152d2fd24f8f1085b5dbf3d/) | unbekannt | Post-Exploitat | **85.1** | 🔴 KRITISCH | – | – | ? |
| [d56604ca79778e…](https://bazaar.abuse.ch/sample/d56604ca79778ee45d9f95440e80abe2d19ac289a397bd5e7f4640ddcb110b2e/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [2466467dbe2eea…](https://bazaar.abuse.ch/sample/2466467dbe2eea1c1ba1c49824cc79741e14ffc905d584c7a0a6e1b506856ccb/) | Mirai | Botnet/IoT | **84.1** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.0% Erkennungsrate (6911/8534 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.0% | 6911/8534 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.3% | 6601/8534 |
| 6 | Ad-Aware | 75.0% | 3/4 |
| 7 | Kaspersky | 74.7% | 6376/8533 |
| 8 | Google | 71.3% | 6078/8530 |
| 9 | Rising | 68.5% | 5850/8534 |
| 10 | Tamiza | 67.8% | 160/236 |
| 11 | Varist | 65.9% | 5624/8529 |
| 12 | Tencent | 64.9% | 5396/8308 |
| 13 | Avast | 64.6% | 5513/8530 |
| 14 | AVG | 64.6% | 5513/8529 |
| 15 | huorong | 61.1% | 5212/8525 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 58 | 57.4% |
| 🤖 Android | 23 | 22.8% |
| 🪟 Windows | 13 | 12.9% |
| ❓ Unbekannt | 6 | 5.9% |
| 📦 Archiv | 1 | 1.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 76 | 75.2% |
| APK-Sideloading | 23 | 22.8% |
| MaaS-Loader | 2 | 2.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 50 | 49.5% |
| 2 | 🇺🇸 US | 34 | 33.7% |
| 3 | 🌐 MY | 7 | 6.9% |
| 4 | 🇳🇱 NL | 5 | 5.0% |
| 5 | 🇫🇷 FR | 2 | 2.0% |
| 6 | 🇭🇺 HU | 2 | 2.0% |
| 7 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 32 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 28 |
| Lateral Movement | 28 |
| Command and Control | 4 |
| Collection | 4 |

<details><summary>cde2b4fbf998a3d46780… – njrat | 🔴 KRITISCH 89.1/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>fdeb738601d138794fc6… – njrat | 🔴 KRITISCH 89.1/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>f6077a28228d0831271f… – njrat | 🔴 KRITISCH 89.1/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [ecb0c530ca746b1a2bc4…](https://bazaar.abuse.ch/sample/ecb0c530ca746b1a2bc44a9766dc9286e09744c27bfee3adb4bd62086cf56d3c/)

- **Familie:** unbekannt
- **Erkannt von:** 0 von 74 Engines (0.0%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** –
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

### [23be864ee8764d0a2c78…](https://bazaar.abuse.ch/sample/23be864ee8764d0a2c78f13926055b1a71c57e86b3ff591f4d2ad26f2e576ce2/)

- **Familie:** T5
- **Erkannt von:** 5 von 74 Engines (6.8%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** Trojan:Script/MaliciousUrl.T5
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (5/74):**

| Engine | Erkannter Name |
|--------|----------------|
| DrWeb | `Linux.DownLoader.3866` |
| Kaspersky | `HEUR:Trojan-Downloader.Shell.Agent.bc` |
| Microsoft 🛡️ | `Trojan:Script/Sabsik.EN.A!ml` |
| Tamiza | `Trojan:Script/MaliciousUrl.T5` |
| alibabacloud | `Trojan[downloader]:Linux/Agent.bz` |

### [f4020b2789fe92eb8e0f…](https://bazaar.abuse.ch/sample/f4020b2789fe92eb8e0f7ba05f38a07aa6aa6089609474f5ed8a610b511231c1/)

- **Familie:** Mirai
- **Erkannt von:** 26 von 74 Engines (35.1%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Trojan.Linux.Mirai.39504433
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Trojan.Linux.Mirai.39504433`

**Erkennende Engines (26/74):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Trojan.Linux.Mirai.39504433` |
| AVG | `ELF:MiraiDownloader-RA [Drp]` |
| AhnLab-V3 | `Downloader/Linux.Mirai.XE120` |
| Arcabit | `Trojan.Linux.Mirai.D25ACA31` |
| Avast | `ELF:MiraiDownloader-RA [Drp]` |
| Avast-Mobile | `ELF:MiraiDownloader-QZ [Drp]` |
| Avira | `DR/LINUX.MiraiDown.RA` |
| BitDefender 🛡️ | `Trojan.Linux.Mirai.39504433` |
| CTX | `elf.trojan.mirai` |
| Cynet | `Malicious (score: 99)` |
| Emsisoft | `Trojan.Linux.Mirai.39504433 (B)` |
| F-Secure | `Dropper.DR/LINUX.MiraiDown.RA` |
| GData | `Trojan.Linux.Mirai.39504433` |
| Google | `Detected` |
| Ikarus | `Backdoor.Linux.Mirai` |
| Jiangmin | `TrojanDownloader.Linux.amz` |
| Kaspersky | `HEUR:Trojan-Downloader.Linux.Mirai.d` |
| MicroWorld-eScan | `Trojan.Linux.Mirai.39504433` |
| Microsoft 🛡️ | `Backdoor:Linux/Mirai.GZ!MTB` |
| Sangfor | `Suspicious.Linux.Save.a` |
| Skyhigh | `GenericRXLB-RE!C3248FAAE0E9` |
| Tamiza | `Trojan:Linux/TinyHttpStager.T3` |
| Tencent | `Trojan.Linux.MpslBot.resra` |
| TrellixENS | `GenericRXLB-RE!C3248FAAE0E9` |
| VIPRE | `Trojan.Linux.Mirai.39504433` |
| huorong | `Trojan/Linux.Mirai.t` |

### [301a1f5fa774475d78e2…](https://bazaar.abuse.ch/sample/301a1f5fa774475d78e2e4a952ada34f9763780f264b3b121f241b7569df54e2/)

- **Familie:** Mirai
- **Erkannt von:** 10 von 74 Engines (13.5%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Trojan/Linux.Mirai.pd
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (10/74):**

| Engine | Erkannter Name |
|--------|----------------|
| Antiy-AVL | `Trojan[Backdoor]/Linux.Mirai` |
| ESET-NOD32 | `Linux/Mirai_AGen.AIJ trojan` |
| Fortinet | `ELF/Mirai_AGen.AIH!tr` |
| Google | `Detected` |
| Ikarus | `Trojan.Linux.Mirai` |
| McAfeeD | `Trojan:Linux/Mirai.ERC` |
| Microsoft 🛡️ | `Trojan:Script/Wacatac.B!ml` |
| Rising | `Backdoor.Mirai/Linux!1.14F4B (CLASSIC)` |
| Tamiza | `Backdoor:Linux/Gafgyt.B` |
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

- **elf** (42×)
- **Mirai** (27×)
- **apk** (23×)
- **TAJAPPS** (23×)
- **Torii** (23×)
- **honeypot** (22×)
- **signed** (15×)
- **GhostBatRAT** (13×)
- **sh** (13×)
- **exe** (11×)
- **jar** (5×)
- **java** (5×)
- **minecraft** (5×)
- **rat** (5×)
- **stealer** (5×)

## Änderungen – 24h-Vergleich

- ↑ **unbekannt** +8 (54→62)
- ↓ **Prometei** -1 (5→4)
- ↑ **njrat** +2 (2→4)
- neu: **CoinMiner** (1)
- neu: **T5** (1)
- neu: **Hajime** (1)

## Änderungen – 7d-Vergleich

- ↑ **unbekannt** +14 (48→62)
- ↓ **Mirai** -9 (37→28)
- ↓ **Prometei** -1 (5→4)
- ↑ **njrat** +3 (1→4)
- neu: **T5** (1)
- neu: **Hajime** (1)
- weg: **Snowlight** (war 2)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 7.244 MB |
| σ Dateigröße | 15.692 MB |
| Ø Risiko-Score | 65.8/100 |
| Ø Klassifikations-Konfidenz | 67.1% |
| Samples mit VT | 5/101 |
| Samples mit MITRE | 32/101 |
| Eindeutige Familien | 7 |
| Eindeutige Tags | 40 |
| Unbekannte Familien | 10 (9.9%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 23:12 | [454ae4d0a0e7…](https://bazaar.abuse.ch/sample/454ae4d0a0e7836e53b43ebb0275995d4c9d426c1731a3ebabf2799c0d6a1bce/) | `apk` | unbekannt | 81.3 | – | – | 🇺🇸US |
| 23:12 | [95e2f461fb31…](https://bazaar.abuse.ch/sample/95e2f461fb310ebeff95fb132469555f4df609da2dc3244a6d7f868fbbca0c48/) | `sh` | unbekannt | 32.7 | – | – | 🇺🇸US |
| 23:04 | [d56604ca7977…](https://bazaar.abuse.ch/sample/d56604ca79778ee45d9f95440e80abe2d19ac289a397bd5e7f4640ddcb110b2e/) | `elf` | Mirai | 84.4 | – | – | 🇺🇸US |
| 23:02 | [8aeab4b3018e…](https://bazaar.abuse.ch/sample/8aeab4b3018e48ee311384d133572efc6eba23adee09b7f09156e37ba1c845eb/) | `elf` | unbekannt | 43.2 | – | – | 🇩🇪DE |
| 23:01 | [fa97b7d96903…](https://bazaar.abuse.ch/sample/fa97b7d969032a1f4b582241f9aaa39b38afa7b0689d8752194ecb9211625cfe/) | `exe` | unbekannt | 38.9 | – | – | 🇩🇪DE |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 29.12.2026 23:15 UTC*