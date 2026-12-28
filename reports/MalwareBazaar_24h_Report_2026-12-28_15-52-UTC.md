# MalwareBazaar – 28.12.2026 15:52 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `93ef52eef6e78c673491…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **80** |
| Höchster Score | **88.9/100** – c631dd352a118bc4… |
| Häufigste Familie | **Mirai** (62x) |
| Häufigster Typ | **elf** (72x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 3 Samples |
| MITRE gemappt | 65 Samples |
| Ø Dateigröße | 4.03 MB (σ=8.23) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 72 | 71.3%  ██████████████ |
| `apk` | 17 | 16.8%  ███ |
| `exe` | 9 | 8.9%  █ |
| `sh` | 3 | 3.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | Mirai | 62 | 61.4% |
| 2 | unbekannt | 27 | 26.7% |
| 3 | Prometei | 9 | 8.9% |
| 4 | njrat | 3 | 3.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Botnet/IoT | 62 | 61.4% | 95% |
| RAT | 20 | 19.8% | 78% |
| Linux-Malware | 9 | 8.9% | 45% |
| Windows-Malware | 4 | 4.0% | 35% |
| Andere / Unbekannt | 3 | 3.0% | 20% |
| Cryptominer | 2 | 2.0% | 75% |
| Trojaner | 1 | 1.0% | 65% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 80 | 79.2% |
| 🟠 HOCH | 5 | 5.0% |
| 🟡 MITTEL | 13 | 12.9% |
| 🟢 NIEDRIG | 3 | 3.0% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [c631dd352a118b…](https://bazaar.abuse.ch/sample/c631dd352a118bc4ff9d0b4f9b23a846f4fc5f17c9ed46047fd83d3e6cffb86a/) | njrat | RAT | **88.9** | 🔴 KRITISCH | – | – | ? |
| [1791653d96296f…](https://bazaar.abuse.ch/sample/1791653d96296fe379de8a598e21d51e7d1b18c6b5030cde1fb3bb4fb0020b92/) | njrat | RAT | **88.6** | 🔴 KRITISCH | – | – | ? |
| [9e8d3c2fc6ba29…](https://bazaar.abuse.ch/sample/9e8d3c2fc6ba2964e5084806fa0a4b2bd03b776f26683fc2842ec187ce572e1d/) | Mirai | Botnet/IoT | **84.1** | 🔴 KRITISCH | – | – | ? |
| [2c2d00cd95a1a2…](https://bazaar.abuse.ch/sample/2c2d00cd95a1a207a8344fa833f70aeb60d9421afb724593341eba3a90c1a594/) | Mirai | Botnet/IoT | **84.0** | 🔴 KRITISCH | – | – | ? |
| [acb32aa5e7b8f8…](https://bazaar.abuse.ch/sample/acb32aa5e7b8f876a81c45c95e8c6a53c57645abf5f0f3fe49cabf87f7d9cf6d/) | Mirai | Botnet/IoT | **84.0** | 🔴 KRITISCH | – | – | ? |
| [74016e3e70b95b…](https://bazaar.abuse.ch/sample/74016e3e70b95bcd3014c851b3dd2ae8cfd39822b152393d2215112c662256d3/) | Mirai | Botnet/IoT | **84.0** | 🔴 KRITISCH | – | – | ? |
| [51191b12ce2cd6…](https://bazaar.abuse.ch/sample/51191b12ce2cd6bde66d8d1b1a7b93088a6f5d597c5c7994e3c0aa2e7280d978/) | Mirai | Botnet/IoT | **84.0** | 🔴 KRITISCH | – | – | ? |
| [f6322abcf953ce…](https://bazaar.abuse.ch/sample/f6322abcf953ce6ec4f860dfb2afef080672160b04f5c41334b7e92a757a4112/) | Mirai | Botnet/IoT | **83.9** | 🔴 KRITISCH | – | – | ? |
| [9996b7dded4ae9…](https://bazaar.abuse.ch/sample/9996b7dded4ae985d156831ad589234b4b18195c15c36a88a094726c6cbe07c8/) | Mirai | Botnet/IoT | **83.9** | 🔴 KRITISCH | – | – | ? |
| [5ed8a868399f29…](https://bazaar.abuse.ch/sample/5ed8a868399f29fbc30d9f53c94f8be84798a4126000c7350e00b3d18c22df1e/) | Mirai | Botnet/IoT | **83.9** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.0% Erkennungsrate (6899/8515 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.0% | 6899/8515 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.4% | 6592/8515 |
| 6 | Ad-Aware | 75.0% | 3/4 |
| 7 | Kaspersky | 74.8% | 6368/8514 |
| 8 | Google | 71.3% | 6068/8511 |
| 9 | Rising | 68.6% | 5842/8515 |
| 10 | Tamiza | 67.9% | 148/218 |
| 11 | Varist | 66.0% | 5616/8510 |
| 12 | Tencent | 65.0% | 5389/8289 |
| 13 | Avast | 64.7% | 5507/8511 |
| 14 | AVG | 64.7% | 5507/8510 |
| 15 | huorong | 61.2% | 5204/8506 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 75 | 74.3% |
| 🤖 Android | 17 | 16.8% |
| 🪟 Windows | 9 | 8.9% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 84 | 83.2% |
| APK-Sideloading | 17 | 16.8% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 75 | 74.3% |
| 2 | 🇺🇸 US | 20 | 19.8% |
| 3 | 🇳🇱 NL | 2 | 2.0% |
| 4 | 🇨🇦 CA | 2 | 2.0% |
| 5 | 🇨🇭 CH | 1 | 1.0% |
| 6 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 65 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 62 |
| Lateral Movement | 62 |
| Command and Control | 3 |
| Collection | 3 |

<details><summary>c631dd352a118bc4ff9d… – njrat | 🔴 KRITISCH 88.9/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>1791653d96296fe379de… – njrat | 🔴 KRITISCH 88.6/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>9e8d3c2fc6ba2964e508… – Mirai | 🔴 KRITISCH 84.1/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>2c2d00cd95a1a207a834… – Mirai | 🔴 KRITISCH 84.0/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>acb32aa5e7b8f876a81c… – Mirai | 🔴 KRITISCH 84.0/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [855874b3c1dccfa0ff72…](https://bazaar.abuse.ch/sample/855874b3c1dccfa0ff725a79303db3942a013b61bb1088023faac44920d14190/)

- **Familie:** Mirai
- **Erkannt von:** 40 von 74 Engines (54.0%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Gen:Variant.Linux.Mirai.33
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Gen:Variant.Linux.Mirai.33`

**Erkennende Engines (40/74):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Gen:Variant.Linux.Mirai.33` |
| AVG | `ELF:Mirai-AHC [Trj]` |
| AhnLab-V3 | `Linux/Mirai.Gen15` |
| Antiy-AVL | `Trojan[Backdoor]/Linux.Gafgyt` |
| Arcabit | `Trojan.Linux.Mirai.33` |
| Avast | `ELF:Mirai-AHC [Trj]` |
| Avast-Mobile | `ELF:Mirai-FY [Trj]` |
| Avira | `EXP/ELF.Mirai.M` |
| BitDefender 🛡️ | `Gen:Variant.Linux.Mirai.33` |
| CTX | `elf.unknown.mirai` |
| ClamAV | `Unix.Trojan.Mirai-7100807-0` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.Mirai.9816` |
| ESET-NOD32 | `Linux/Mirai.F trojan` |
| Emsisoft | `Gen:Variant.Linux.Mirai.33 (B)` |
| F-Secure | `Exploit.EXP/ELF.Mirai.M` |
| Fortinet | `ELF/Mirai.A!tr` |
| GData | `Gen:Variant.Linux.Mirai.33` |
| Google | `Detected` |
| Gridinsoft | `Susp.U.XOREncoded.sd!yf` |
| Ikarus | `Linux.Mirai` |
| Kaspersky | `HEUR:Backdoor.Linux.Mirai.cw` |
| McAfeeD | `Trojan:Linux/Mirai.ERC` |
| MicroWorld-eScan | `Gen:Variant.Linux.Mirai.33` |
| Microsoft 🛡️ | `Backdoor:Linux/Gafgyt.P!MTB` |
| Rising | `Backdoor.Mirai/Linux!1.E816 (CLASSIC)` |
| Sangfor | `Suspicious.Linux.Save.a` |
| SentinelOne | `Static AI - Malicious ELF` |
| Skyhigh | `Lnx/Mirai-FEBO!87DF07C6ADFE` |
| Symantec | `Linux.Mirai!g2` |
| Tamiza | `Backdoor:Linux/Mirai.C` |
| Tencent | `Backdoor.Linux.Mirai.wbc` |
| TrellixENS | `Lnx/Mirai-FEBO!87DF07C6ADFE` |
| TrendMicro | `Backdoor.Linux.MIRAI.SMLBO20` |
| TrendMicro-HouseCall | `Backdoor.Linux.MIRAI.SMLBO20` |
| VIPRE | `Gen:Variant.Linux.Mirai.33` |
| Varist | `E32/Mirai.EH.gen!Camelot` |
| VirIT | `Linux.Mirai.GXK` |
| alibabacloud | `DDOS:Linux/Mirai` |
| huorong | `Trojan/Linux.Mirai.co` |

### [421714dafe522f84e35a…](https://bazaar.abuse.ch/sample/421714dafe522f84e35aa5be519fa0370c7ef29953cfaec2e5e901e6dcaf3bf3/)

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

- **elf** (72×)
- **Mirai** (62×)
- **Torii** (62×)
- **apk** (17×)
- **TAJAPPS** (17×)
- **signed** (11×)
- **GhostBatRAT** (10×)
- **Prometei** (9×)
- **exe** (8×)
- **sh** (3×)
- **cowrie** (2×)
- **honeypot** (2×)
- **njrat** (2×)
- **RAT** (2×)
- **RatHatpayloadviapackeddropper** (2×)

## Änderungen – 24h-Vergleich

- ↑ **Mirai** +34 (28→62)
- ↓ **unbekannt** -34 (61→27)
- ↑ **Prometei** +8 (1→9)
- ↑ **njrat** +2 (1→3)
- weg: **Snowlight** (war 2)

## Änderungen – 7d-Vergleich

- ↑ **Mirai** +27 (35→62)
- ↓ **unbekannt** -22 (49→27)
- ↑ **Prometei** +4 (5→9)
- ↑ **njrat** +2 (1→3)
- weg: **Snowlight** (war 2)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 4.032 MB |
| σ Dateigröße | 8.227 MB |
| Ø Risiko-Score | 75.3/100 |
| Ø Klassifikations-Konfidenz | 81.9% |
| Samples mit VT | 3/101 |
| Samples mit MITRE | 65/101 |
| Eindeutige Familien | 4 |
| Eindeutige Tags | 22 |
| Unbekannte Familien | 3 (3.0%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 15:45 | [099bec2578e9…](https://bazaar.abuse.ch/sample/099bec2578e947ac878a05f76ec3543a65ee2cf5382d8d19a6b12f93a96168df/) | `sh` | unbekannt | 32.6 | – | – | 🇩🇪DE |
| 15:33 | [0100a4380584…](https://bazaar.abuse.ch/sample/0100a438058412cc8d68018a9d2e16b29c80d139f8094288f49dc02c0d73a48c/) | `elf` | unbekannt | 43.1 | – | – | 🇩🇪DE |
| 15:26 | [37bec7fea599…](https://bazaar.abuse.ch/sample/37bec7fea5990010016cecbcb836a997679c9f0320d477a61e21c74a16a4b59b/) | `exe` | unbekannt | 38.7 | – | – | 🇺🇸US |
| 15:26 | [b224e32f5921…](https://bazaar.abuse.ch/sample/b224e32f592179a29c7f70439bce22a8525c4c5468d96ddf1d5d64652cd16d62/) | `sh` | unbekannt | 32.3 | – | – | 🇩🇪DE |
| 15:24 | [d52e5d6c4d60…](https://bazaar.abuse.ch/sample/d52e5d6c4d6033089629a78b163087fd4ed888c4454018bbf69192507d3c4825/) | `exe` | unbekannt | 38.7 | – | – | 🇺🇸US |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 28.12.2026 15:52 UTC*