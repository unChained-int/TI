# MalwareBazaar – 28.12.2026 05:20 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `93ef52eef6e78c673491…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **48** |
| Höchster Score | **84.4/100** – f473b367fe1cffc6… |
| Häufigste Familie | **unbekannt** (67x) |
| Häufigster Typ | **apk** (54x) |
| Hauptplattform | **Android** |
| VT-angereichert | 5 Samples |
| MITRE gemappt | 23 Samples |
| Ø Dateigröße | 10.04 MB (σ=8.98) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `apk` | 54 | 53.5%  ██████████ |
| `elf` | 32 | 31.7%  ██████ |
| `exe` | 7 | 6.9%  █ |
| `macho` | 4 | 4.0%   |
| `sh` | 2 | 2.0%   |
| `msi` | 1 | 1.0%   |
| `zsh` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 67 | 66.3% |
| 2 | Mirai | 21 | 20.8% |
| 3 | Snowlight | 5 | 5.0% |
| 4 | Prometei | 2 | 2.0% |
| 5 | ConnectWise | 2 | 2.0% |
| 6 | Dakkatoni | 1 | 1.0% |
| 7 | B!ml | 1 | 1.0% |
| 8 | SNOWLIGHT | 1 | 1.0% |
| 9 | njrat | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| RAT | 27 | 26.7% | 76% |
| Loader | 25 | 24.8% | 75% |
| Botnet/IoT | 22 | 21.8% | 94% |
| Linux-Malware | 9 | 8.9% | 45% |
| Windows-Malware | 7 | 6.9% | 35% |
| Android-Malware | 5 | 5.0% | 45% |
| Andere / Unbekannt | 4 | 4.0% | 20% |
| Trojaner | 2 | 2.0% | 65% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 48 | 47.5% |
| 🟠 HOCH | 28 | 27.7% |
| 🟡 MITTEL | 21 | 20.8% |
| 🟢 NIEDRIG | 4 | 4.0% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [f473b367fe1cff…](https://bazaar.abuse.ch/sample/f473b367fe1cffc67c5d7bdcc12c81facab1bbb966092a6bd18f721b6223b3d3/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [6c36aa6313e9aa…](https://bazaar.abuse.ch/sample/6c36aa6313e9aa2058559d6502f4e7705f756735216a11f723d0262c18109dcd/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [6e383fdd498be2…](https://bazaar.abuse.ch/sample/6e383fdd498be27a621dd34fe30431665ca7e200486e04a504875253ae4452c1/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [6483f9f9d2bb61…](https://bazaar.abuse.ch/sample/6483f9f9d2bb61e9f4811e07edde62f86f31702c5402d3f15540578c4c73c3f5/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [61136fbada7c84…](https://bazaar.abuse.ch/sample/61136fbada7c84d8eb9f70ef16907cdf4533e511430fd56b3b817cd9b5ed168b/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [232c21d73a23a6…](https://bazaar.abuse.ch/sample/232c21d73a23a60854a87363e089d8346179e6bc109bd48f794dd93bfdd2215d/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [98bd8b91be5753…](https://bazaar.abuse.ch/sample/98bd8b91be5753e889184a296165bc9a225613a449b60e3d18f8a006687fbac4/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [16ebf28843e6fb…](https://bazaar.abuse.ch/sample/16ebf28843e6fb634f9e07edbfa1e4365fa37fdbf02e96411bce470f21cb16c7/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [0cd9c142a5f37e…](https://bazaar.abuse.ch/sample/0cd9c142a5f37e257fd07bb5097884a9fc3ea9f041a7de496fdd1e9773b6dc5d/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [7bfd46035a8f80…](https://bazaar.abuse.ch/sample/7bfd46035a8f80de77d84bf86a763049397bbf5b59d7f8f2a0e6143428806afd/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.0% Erkennungsrate (6896/8512 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.0% | 6896/8512 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.4% | 6589/8512 |
| 6 | Ad-Aware | 75.0% | 3/4 |
| 7 | Kaspersky | 74.8% | 6365/8511 |
| 8 | Google | 71.3% | 6065/8508 |
| 9 | Rising | 68.6% | 5839/8512 |
| 10 | Tamiza | 67.4% | 145/215 |
| 11 | Varist | 66.0% | 5613/8507 |
| 12 | Tencent | 65.0% | 5386/8286 |
| 13 | Avast | 64.7% | 5504/8508 |
| 14 | AVG | 64.7% | 5504/8507 |
| 15 | huorong | 61.2% | 5201/8503 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🤖 Android | 54 | 53.5% |
| 🐧 Linux | 35 | 34.7% |
| 🪟 Windows | 8 | 7.9% |
| 🍎 macOS | 4 | 4.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| APK-Sideloading | 54 | 53.5% |
| Unbekannt / nicht bestimmbar | 44 | 43.6% |
| MaaS-Loader | 2 | 2.0% |
| Trojanisierte Software | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇺🇸 US | 85 | 84.2% |
| 2 | 🇩🇪 DE | 14 | 13.9% |
| 3 | 🇨🇭 CH | 1 | 1.0% |
| 4 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 23 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 22 |
| Lateral Movement | 22 |
| Command and Control | 1 |
| Collection | 1 |

<details><summary>f473b367fe1cffc67c5d… – Mirai | 🔴 KRITISCH 84.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>6c36aa6313e9aa205855… – Mirai | 🔴 KRITISCH 84.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>6e383fdd498be27a621d… – Mirai | 🔴 KRITISCH 84.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>6483f9f9d2bb61e9f481… – Mirai | 🔴 KRITISCH 84.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>61136fbada7c84d8eb9f… – Mirai | 🔴 KRITISCH 84.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [bbf3afa48ff6ccf87baf…](https://bazaar.abuse.ch/sample/bbf3afa48ff6ccf87bafe95d0c4c152e1a1ab94c00b1838a86c52e1c3617a364/)

- **Familie:** Mirai
- **Erkannt von:** 46 von 75 Engines (61.3%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Trojan.Linux.Mozi.21
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Trojan.Linux.Mozi.21`

**Erkennende Engines (46/75):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Trojan.Linux.Mozi.21` |
| AVG | `ELF:Agent-BCV [Trj]` |
| AhnLab-V3 | `Trojan/Linux.Truncpx.26372` |
| Antiy-AVL | `Trojan[Backdoor]/Linux.Mirai` |
| Arcabit | `Trojan.Linux.Mozi.21` |
| Avast | `ELF:Agent-BCV [Trj]` |
| Avast-Mobile | `ELF:Agent-BCV [Trj]` |
| Avira | `EXP/ELF.Mirai.O` |
| BitDefender 🛡️ | `Trojan.Linux.Mozi.21` |
| CTX | `elf.trojan.mozi` |
| ClamAV | `Unix.Trojan.Mirai-7100807-0` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.Mirai.10589` |
| ESET-NOD32 | `Linux/Mozi.A trojan` |
| Elastic | `Linux.Generic.Threat` |
| Emsisoft | `Trojan.Linux.Mozi.21 (B)` |
| F-Secure | `Exploit.EXP/ELF.Mirai.O` |
| Fortinet | `ELF/Mirai.B!tr` |
| GData | `Trojan.Linux.Mozi.21` |
| Google | `Detected` |
| Gridinsoft | `Susp.U.XOREncoded.sd!yf` |
| Jiangmin | `Backdoor.Linux.fiyg` |
| Kaspersky | `HEUR:Backdoor.Linux.Mirai.b` |
| Kingsoft | `Linux.Backdoor.elf.2050727` |
| Lionic | `Trojan.Linux.Mirai.K!c` |
| MaxSecure | `Trojan.Malware.121218.susgen` |
| McAfeeD | `ti!BBF3AFA48FF6` |
| MicroWorld-eScan | `Trojan.Linux.Mozi.21` |
| Microsoft 🛡️ | `Backdoor:Linux/Mirai.I!xp` |
| Rising | `Backdoor.Mozi/Linux!1.10195 (CLASSIC)` |
| Sangfor | `Suspicious.Linux.Save.a` |
| SentinelOne | `Static AI - Malicious ELF` |
| Skyhigh | `GenericRXMO-TU!ADF039265306` |
| Sophos | `Mal/Generic-S` |
| Symantec | `Trojan.Gen.2` |
| Tencent | `Backdoor.Linux.Mirai.ck` |
| TrellixENS | `GenericRXMO-TU!ADF039265306` |
| TrendMicro | `TROJ_FRS.0NA103IO21` |
| TrendMicro-HouseCall | `TROJ_FRS.0NA103IO21` |
| VBA32 | `Trojan.Linux.Mirai` |
| VIPRE | `Trojan.Linux.Mozi.21` |
| Varist | `E32/Mozi.B` |
| VirIT | `Linux.Mirai.HFL` |
| Zillya | `Trojan.Mirai.Linux.74014` |
| alibabacloud | `Backdoor:Linux/Mirai.A` |
| huorong | `Backdoor/Linux.Gafgyt.t` |

### [66f1113d02b7298ced34…](https://bazaar.abuse.ch/sample/66f1113d02b7298ced34fe2890ffdd94009956ed4e6fb3fb946f78ec748c14de/)

- **Familie:** Mirai
- **Erkannt von:** 44 von 75 Engines (58.7%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Trojan.Linux.Mozi.21
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Trojan.Linux.Mozi.21`

**Erkennende Engines (44/75):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Trojan.Linux.Mozi.21` |
| AVG | `ELF:Agent-BCV [Trj]` |
| AhnLab-V3 | `Trojan/Linux.Truncpx.26372` |
| Antiy-AVL | `Trojan[Backdoor]/Linux.Mirai` |
| Arcabit | `Trojan.Linux.Mozi.21` |
| Avast | `ELF:Agent-BCV [Trj]` |
| Avast-Mobile | `ELF:Agent-BCV [Trj]` |
| Avira | `TR/LINUX.Agent.BCV` |
| BitDefender 🛡️ | `Trojan.Linux.Mozi.21` |
| CTX | `elf.trojan.mirai` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.Mirai.4873` |
| ESET-NOD32 | `Linux/Mozi.A trojan` |
| Elastic | `Linux.Generic.Threat` |
| Emsisoft | `Trojan.Linux.Mozi.21 (B)` |
| F-Secure | `Trojan.TR/LINUX.Agent.BCV` |
| Fortinet | `ELF/Mirai.B!tr` |
| GData | `Trojan.Linux.Mozi.21` |
| Google | `Detected` |
| Jiangmin | `Backdoor.Linux.fiyg` |
| Kaspersky | `HEUR:Backdoor.Linux.Mirai.b` |
| Lionic | `Trojan.Linux.Mozi.4!c` |
| MaxSecure | `Trojan.Malware.121218.susgen` |
| McAfeeD | `ti!66F1113D02B7` |
| MicroWorld-eScan | `Trojan.Linux.Mozi.21` |
| Microsoft 🛡️ | `Backdoor:Linux/Mirai.I!xp` |
| Rising | `Backdoor.Mozi/Linux!1.10195 (CLASSIC)` |
| Sangfor | `Backdoor.Linux.Mirai.Vljm` |
| SentinelOne | `Static AI - Malicious ELF` |
| Skyhigh | `GenericRXOT-QP!97E179FF1617` |
| Sophos | `Mal/Generic-S` |
| Symantec | `Linux.Mirai` |
| Tencent | `Backdoor.Linux.Mirai.ck` |
| TrellixENS | `GenericRXOT-QP!97E179FF1617` |
| TrendMicro | `TROJ_FRS.0NA103AN23` |
| TrendMicro-HouseCall | `TROJ_FRS.0NA103AN23` |
| VBA32 | `Trojan.Linux.Mirai` |
| VIPRE | `Trojan.Linux.Mozi.21` |
| Varist | `E32/Mozi.B` |
| VirIT | `Linux.Mirai.HFL` |
| Xcitium | `Malware@#1wrtalyrqbkx9` |
| Zillya | `Trojan.Mirai.Linux.74014` |
| alibabacloud | `Backdoor:Linux/Mozi.A` |
| huorong | `Trojan/Linux.Agent.cp` |

### [4271bf5ede413a2192cb…](https://bazaar.abuse.ch/sample/4271bf5ede413a2192cb4cd8969ffd4678b40b1f6bc9ebb96dcc66f384f4b7b6/)

- **Familie:** Prometei
- **Erkannt von:** 35 von 74 Engines (47.3%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Trojan.Linux.Prometei.118
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Trojan.Linux.Prometei.118`

**Erkennende Engines (35/74):**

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
| Lionic | `Trojan.ELF.Prometei.4!c` |
| McAfeeD | `Trojan:Win/Prometei.P` |
| MicroWorld-eScan | `Trojan.Linux.Prometei.118` |
| Microsoft 🛡️ | `Trojan:Linux/CoinMiner.MK!MTB` |
| Rising | `Backdoor.Prometei/Linux!1.DBE7 (CLASSIC)` |
| SentinelOne | `Static AI - Malicious ELF` |
| Skyhigh | `Prometei!C11474DFF7FC` |
| Sophos | `Mal/Generic-S` |
| Tamiza | `Backdoor:Linux/CoinMiner.T1` |
| Tencent | `Backdoor.Linux.Prometei.c` |
| VIPRE | `Trojan.Linux.Prometei.118` |
| Varist | `E64/PrometeiS.C` |
| huorong | `Trojan/Prometei.c` |

### [18303cdc4f54b21f415d…](https://bazaar.abuse.ch/sample/18303cdc4f54b21f415dc032a997811ef5861196f51c9574a3dc45e5d7dc9627/)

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

- **apk** (54×)
- **TAJAPPS** (54×)
- **signed** (47×)
- **elf** (30×)
- **Androiddropper** (21×)
- **GhostBatRAT** (18×)
- **Mirai** (12×)
- **mirai** (10×)
- **honeypot** (9×)
- **cowrie** (8×)
- **ssh** (8×)
- **exe** (6×)
- **Snowlight** (5×)
- **ClickFix** (4×)
- **Foxveil** (4×)

## Änderungen – 24h-Vergleich

- ↑ **unbekannt** +6 (61→67)
- ↓ **Mirai** -8 (29→21)
- neu: **Snowlight** (5)
- ↑ **Prometei** +1 (1→2)
- neu: **ConnectWise** (2)
- neu: **Dakkatoni** (1)
- neu: **B!ml** (1)
- neu: **SNOWLIGHT** (1)
- weg: **CoinMiner** (war 2)

## Änderungen – 7d-Vergleich

- ↑ **unbekannt** +20 (47→67)
- ↓ **Mirai** -15 (36→21)
- ↑ **Snowlight** +4 (1→5)
- ↓ **Prometei** -3 (5→2)
- ↑ **ConnectWise** +1 (1→2)
- neu: **Dakkatoni** (1)
- neu: **B!ml** (1)
- neu: **SNOWLIGHT** (1)
- weg: **FunStealer** (war 3)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 10.036 MB |
| σ Dateigröße | 8.978 MB |
| Ø Risiko-Score | 68.9/100 |
| Ø Klassifikations-Konfidenz | 70.0% |
| Samples mit VT | 5/101 |
| Samples mit MITRE | 23/101 |
| Eindeutige Familien | 9 |
| Eindeutige Tags | 40 |
| Unbekannte Familien | 4 (4.0%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 05:16 | [7e57214d87c4…](https://bazaar.abuse.ch/sample/7e57214d87c40a3c6ffa362cb8490f85ff230cc087eedd160bc202882ae17cb8/) | `apk` | unbekannt | 81.2 | – | – | 🇺🇸US |
| 05:15 | [79868017f807…](https://bazaar.abuse.ch/sample/79868017f807e285849a3120b322e80118af02030c0cae38867d5801db0061ae/) | `apk` | unbekannt | 81.2 | – | – | 🇺🇸US |
| 05:15 | [b501e915217c…](https://bazaar.abuse.ch/sample/b501e915217ce9ed00d0530f5de738b527b490d948d786cc7df044cc8738d14c/) | `apk` | unbekannt | 81.2 | – | – | 🇺🇸US |
| 05:15 | [0788e4e160b0…](https://bazaar.abuse.ch/sample/0788e4e160b0388237d55e756e0882728da89b6e399a93a12c3e5eba9378d865/) | `apk` | unbekannt | 75.0 | – | – | 🇺🇸US |
| 05:14 | [4c0c88841e2f…](https://bazaar.abuse.ch/sample/4c0c88841e2fa9ea26ef769c998f0f4bccc0fdb82cac527434d8cb55b848ac72/) | `apk` | unbekannt | 81.2 | – | – | 🇺🇸US |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 28.12.2026 05:20 UTC*