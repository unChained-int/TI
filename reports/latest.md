# MalwareBazaar – 25.12.2026 05:43 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `93ef52eef6e78c673491…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **21** |
| Höchster Score | **97.4/100** – 6bfa823aff6912dd… |
| Häufigste Familie | **unbekannt** (67x) |
| Häufigster Typ | **elf** (31x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 5 Samples |
| MITRE gemappt | 9 Samples |
| Ø Dateigröße | 3.34 MB (σ=5.68) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 31 | 30.7%  ██████ |
| `macho` | 31 | 30.7%  ██████ |
| `exe` | 25 | 24.8%  ████ |
| `apk` | 7 | 6.9%  █ |
| `sh` | 6 | 5.9%  █ |
| `dll` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 67 | 66.3% |
| 2 | Prometei | 11 | 10.9% |
| 3 | Mirai | 7 | 6.9% |
| 4 | Snowlight | 3 | 3.0% |
| 5 | VShell | 2 | 2.0% |
| 6 | SNOWLIGHT | 2 | 2.0% |
| 7 | njrat | 2 | 2.0% |
| 8 | WannaCry | 1 | 1.0% |
| 9 | ConnectWise | 1 | 1.0% |
| 10 | AgentTesla | 1 | 1.0% |
| 11 | Malware | 1 | 1.0% |
| 12 | XenoRAT | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Linux-Malware | 20 | 19.8% | 45% |
| Windows-Malware | 18 | 17.8% | 35% |
| Loader | 18 | 17.8% | 75% |
| Andere / Unbekannt | 13 | 12.9% | 20% |
| Infostealer | 9 | 8.9% | 75% |
| Botnet/IoT | 8 | 7.9% | 92% |
| Android-Malware | 7 | 6.9% | 45% |
| Trojaner | 4 | 4.0% | 65% |
| RAT | 3 | 3.0% | 88% |
| Ransomware | 1 | 1.0% | 95% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 21 | 20.8% |
| 🟠 HOCH | 22 | 21.8% |
| 🟡 MITTEL | 45 | 44.6% |
| 🟢 NIEDRIG | 13 | 12.9% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [6bfa823aff6912…](https://bazaar.abuse.ch/sample/6bfa823aff6912dd150df6cd779f567576c483f72a2fe07e7da1a5c161d6ae53/) | WannaCry | Ransomware | **97.4** | 🔴 KRITISCH | – | – | ? |
| [57ae7e21d7b0d9…](https://bazaar.abuse.ch/sample/57ae7e21d7b0d9e992c0b5da6e80c50b94c1efdd3a1e0c9ba0e257832e3709d0/) | njrat | RAT | **87.1** | 🔴 KRITISCH | – | – | ? |
| [f07216b8607c34…](https://bazaar.abuse.ch/sample/f07216b8607c347781b642cec2510df522524c9d375b9fb44e0e12bd417c7423/) | Mirai | Botnet/IoT | **83.9** | 🔴 KRITISCH | – | – | ? |
| [03c293cf6cdc79…](https://bazaar.abuse.ch/sample/03c293cf6cdc7983166238da9e7c058d67ce34150740d9aba771824d3d565fcb/) | Mirai | Botnet/IoT | **83.6** | 🔴 KRITISCH | – | – | ? |
| [d442dcc6f241a7…](https://bazaar.abuse.ch/sample/d442dcc6f241a76c4caf67a50fe4d9fb907506bf95fe1eee97fb7e419a4b8034/) | Mirai | Botnet/IoT | **83.1** | 🔴 KRITISCH | – | – | ? |
| [a18b6812025ab5…](https://bazaar.abuse.ch/sample/a18b6812025ab5202bad067e8a21af692be4fb267e91fe48b17e177c934a6fe7/) | Mirai | Botnet/IoT | **83.1** | 🔴 KRITISCH | – | – | ? |
| [0d936d6aec9239…](https://bazaar.abuse.ch/sample/0d936d6aec923982adee39558daa1ba7f3da3d0ae052c8eccf0768808c6613a0/) | unbekannt | Infostealer | **81.8** | 🔴 KRITISCH | – | – | ? |
| [0841a6a623aa9d…](https://bazaar.abuse.ch/sample/0841a6a623aa9dc9a0e49334902c22e17e3dbd9d7a6848221cbd67a9d7fac10f/) | unbekannt | Infostealer | **81.8** | 🔴 KRITISCH | – | – | ? |
| [97cb2142df5a5b…](https://bazaar.abuse.ch/sample/97cb2142df5a5b0779b15bb55b34e2f4bf9589515b3b5e85a0a100729dc25cf2/) | Mirai | Botnet/IoT | **81.8** | 🔴 KRITISCH | – | – | ? |
| [d31b01e53e2763…](https://bazaar.abuse.ch/sample/d31b01e53e276364e142257bb35b71da816d21d301b279d198f5a54a1ee0292d/) | CoinMiner | Trojaner | **81.3** | 🔴 KRITISCH | 4.0% | ⚠️ KAUM ERKANNT | ✗ |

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

**Microsoft Defender (Pflicht-Check):** 81.0% Erkennungsrate (6857/8463 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.0% | 6857/8463 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.5% | 6555/8463 |
| 6 | Ad-Aware | 75.0% | 3/4 |
| 7 | Kaspersky | 74.8% | 6333/8462 |
| 8 | Google | 71.3% | 6028/8459 |
| 9 | Rising | 68.6% | 5808/8463 |
| 10 | Varist | 66.0% | 5586/8458 |
| 11 | Tencent | 65.0% | 5356/8237 |
| 12 | Avast | 64.7% | 5469/8459 |
| 13 | AVG | 64.7% | 5469/8458 |
| 14 | Tamiza | 63.1% | 106/168 |
| 15 | huorong | 61.1% | 5169/8454 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 39 | 38.6% |
| 🍎 macOS | 31 | 30.7% |
| 🪟 Windows | 24 | 23.8% |
| 🤖 Android | 7 | 6.9% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 74 | 73.3% |
| MaaS-Loader | 18 | 17.8% |
| APK-Sideloading | 7 | 6.9% |
| Exploit / N-Day | 1 | 1.0% |
| Phishing / E-Mail-Anhang | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇺🇸 US | 61 | 60.4% |
| 2 | 🇩🇪 DE | 21 | 20.8% |
| 3 | 🇫🇷 FR | 10 | 9.9% |
| 4 | 🇳🇱 NL | 4 | 4.0% |
| 5 | 🇯🇵 JP | 2 | 2.0% |
| 6 | 🇪🇸 ES | 1 | 1.0% |
| 7 | 🇨🇦 CA | 1 | 1.0% |
| 8 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 9 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 7 |
| Lateral Movement | 7 |
| Command and Control | 2 |
| Collection | 2 |

<details><summary>57ae7e21d7b0d9e992c0… – njrat | 🔴 KRITISCH 87.1/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>f07216b8607c347781b6… – Mirai | 🔴 KRITISCH 83.9/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>03c293cf6cdc79831662… – Mirai | 🔴 KRITISCH 83.6/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>d442dcc6f241a76c4caf… – Mirai | 🔴 KRITISCH 83.1/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [e105076479916b3c4991…](https://bazaar.abuse.ch/sample/e105076479916b3c4991d63d7b93ac0c104557142088d22b440abbb7e080c558/)

- **Familie:** Prometei
- **Erkannt von:** 32 von 74 Engines (43.2%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Trojan.Linux.Prometei.118
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Trojan.Linux.Prometei.118`

**Erkennende Engines (32/74):**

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
| Skyhigh | `Prometei!BD9D13D8AF13` |
| Tamiza | `Backdoor:Linux/CoinMiner.T1` |
| Tencent | `Backdoor.Linux.Prometei.c` |
| VIPRE | `Trojan.Linux.Prometei.118` |
| Varist | `E64/PrometeiS.C` |
| huorong | `Trojan/Prometei.c` |

### [68764f41176941a1233c…](https://bazaar.abuse.ch/sample/68764f41176941a1233ca86c00510bf71a2cfa66c65e8953ad3eebdba42b979e/)

- **Familie:** Prometei
- **Erkannt von:** 35 von 74 Engines (47.3%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Trojan.Linux.Prometei.7
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Trojan.Linux.Prometei.7`

**Erkennende Engines (35/74):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Trojan.Linux.Prometei.7` |
| AVG | `ELF:Prometei-C [Trj]` |
| AhnLab-V3 | `Trojan/Linux.Prometei.SE260` |
| Antiy-AVL | `Trojan[Backdoor]/Linux.Prometei` |
| Arcabit | `Trojan.Linux.Prometei.7` |
| Avast | `ELF:Prometei-C [Trj]` |
| Avast-Mobile | `ELF:Prometei-B [Trj]` |
| BitDefender 🛡️ | `Trojan.Linux.Prometei.7` |
| CTX | `elf.trojan.prometei` |
| ClamAV | `Unix.Trojan.Prometei-10042489-0` |
| DrWeb | `Linux.BackDoor.Prometei.12` |
| ESET-NOD32 | `Linux/Prometei.B trojan` |
| Emsisoft | `Trojan.Linux.Prometei.7 (B)` |
| Fortinet | `Linux/Prometei.B!tr` |
| GData | `Trojan.Linux.Prometei.7` |
| Google | `Detected` |
| Ikarus | `Trojan.Linux.Prometei` |
| Jiangmin | `Backdoor.Linux.jbew` |
| Kaspersky | `HEUR:Backdoor.Linux.Prometei.a` |
| McAfeeD | `Trojan:Win/Prometei.P` |
| MicroWorld-eScan | `Trojan.Linux.Prometei.7` |
| Microsoft 🛡️ | `Backdoor:Linux/Prometei.B!MTB` |
| Rising | `Backdoor.Prometei/Linux!1.DBE7 (CLASSIC)` |
| SentinelOne | `Static AI - Malicious ELF` |
| Sophos | `Linux/Bdoor-BIT` |
| Symantec | `Linux.Prometei!g1` |
| Tamiza | `Backdoor:Linux/Prometei.A` |
| Tencent | `Trojan.Linux.Prometei.ca` |
| VBA32 | `Trojan.Linux.Multiverze` |
| VIPRE | `Trojan.Linux.Prometei.7` |
| Varist | `E32/Prometei.B.gen!Eldorado` |
| Zillya | `Trojan.Prometei.Linux.27` |
| ZoneAlarm | `Linux/Bdoor-BIT` |
| alibabacloud | `Miner:Win/Prometei.8f0d9748` |
| huorong | `Trojan/Prometei.g` |

### [31397c6aaac3938abffd…](https://bazaar.abuse.ch/sample/31397c6aaac3938abffd4fa96973c9f8562e7fe0d93b7ff4a12eb97cb6fce8ad/)

- **Familie:** Malware
- **Erkannt von:** 14 von 74 Engines (18.9%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** W32.Malware.30D5F013
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (14/74):**

| Engine | Erkannter Name |
|--------|----------------|
| APEX | `Malicious` |
| Bkav | `W32.Malware.30D5F013` |
| CrowdStrike | `win/malicious_confidence_70% (W)` |
| Cylance | `Unsafe` |
| DeepInstinct | `MALICIOUS` |
| Kaspersky | `HEUR:Trojan.MSIL.Scar.gen` |
| Kingsoft | `malware.kb.c.985` |
| Malwarebytes | `MachineLearning/Anomalous.95%` |
| McAfeeD | `Real Protect-LS!9D904E76558A` |
| Paloalto | `generic.ml` |
| SentinelOne | `Static AI - Suspicious PE` |
| Sophos | `Mal/Generic-S` |
| Trapmine | `malicious.moderate.ml.score` |
| TrendMicro-HouseCall | `Trojan.Win32.VSX.PE04CAV` |

### [d31b01e53e276364e142…](https://bazaar.abuse.ch/sample/d31b01e53e276364e142257bb35b71da816d21d301b279d198f5a54a1ee0292d/)

- **Familie:** CoinMiner
- **Erkannt von:** 3 von 74 Engines (4.0%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** Trojan/Linux.CoinMiner.fc
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (3/74):**

| Engine | Erkannter Name |
|--------|----------------|
| Microsoft 🛡️ | `Trojan:Linux/Infostealer.DA!MTB` |
| Tamiza | `ML:Linux/Generic.T5` |
| huorong | `Trojan/Linux.CoinMiner.fc` |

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

- **macho** (31×)
- **elf** (30×)
- **exe** (25×)
- **ClickFix** (25×)
- **Mach-O** (25×)
- **macOS** (25×)
- **Foxveil** (19×)
- **loader** (18×)
- **Prometei** (11×)
- **stealer** (8×)
- **signed** (7×)
- **apk** (7×)
- **AMOS** (7×)
- **sh** (6×)
- **Mirai** (6×)

## Änderungen – 24h-Vergleich

- ↑ **unbekannt** +1 (66→67)
- ↑ **Prometei** +4 (7→11)
- ↓ **Mirai** -10 (17→7)
- neu: **Snowlight** (3)
- neu: **VShell** (2)
- neu: **SNOWLIGHT** (2)
- ↑ **njrat** +1 (1→2)
- neu: **AgentTesla** (1)
- weg: **Gafgyt** (war 3)

## Änderungen – 7d-Vergleich

- ↑ **unbekannt** +22 (45→67)
- ↑ **Prometei** +5 (6→11)
- ↓ **Mirai** -23 (30→7)
- ↑ **Snowlight** +2 (1→3)
- neu: **VShell** (2)
- neu: **SNOWLIGHT** (2)
- ↑ **njrat** +1 (1→2)
- neu: **WannaCry** (1)
- neu: **AgentTesla** (1)
- weg: **VisionBot** (war 5)
- weg: **FunStealer** (war 3)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 3.335 MB |
| σ Dateigröße | 5.676 MB |
| Ø Risiko-Score | 53.9/100 |
| Ø Klassifikations-Konfidenz | 54.4% |
| Samples mit VT | 5/101 |
| Samples mit MITRE | 9/101 |
| Eindeutige Familien | 14 |
| Eindeutige Tags | 47 |
| Unbekannte Familien | 13 (12.9%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 05:37 | [12a6fb2e849f…](https://bazaar.abuse.ch/sample/12a6fb2e849fbaf3a61ab59b6a7b62c0a1a4bd3df27bcf78d22aa626a86ecc86/) | `exe` | unbekannt | 39.0 | – | – | 🌐ES |
| 05:24 | [24dea5eb5666…](https://bazaar.abuse.ch/sample/24dea5eb5666224bb7d7cd241a5f192b75ebcb1a14fec01c741c9574eef2b8a7/) | `exe` | unbekannt | 38.8 | – | – | 🇺🇸US |
| 05:24 | [4b32d43e0db4…](https://bazaar.abuse.ch/sample/4b32d43e0db4325ad2b6097e2bb20f15c2349734c2ddd97684359d406427bcd2/) | `sh` | unbekannt | 32.5 | – | – | 🇩🇪DE |
| 05:15 | [6bfa823aff69…](https://bazaar.abuse.ch/sample/6bfa823aff6912dd150df6cd779f567576c483f72a2fe07e7da1a5c161d6ae53/) | `exe` | WannaCry | 97.4 | – | – | 🇺🇸US |
| 05:11 | [0d936d6aec92…](https://bazaar.abuse.ch/sample/0d936d6aec923982adee39558daa1ba7f3da3d0ae052c8eccf0768808c6613a0/) | `exe` | unbekannt | 81.8 | – | – | 🇫🇷FR |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 25.12.2026 05:43 UTC*