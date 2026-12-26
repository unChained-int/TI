# MalwareBazaar – 26.12.2026 23:27 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `93ef52eef6e78c673491…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **61** |
| Höchster Score | **89.7/100** – a852f890e33555e2… |
| Häufigste Familie | **unbekannt** (49x) |
| Häufigster Typ | **elf** (67x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 4 Samples |
| MITRE gemappt | 46 Samples |
| Ø Dateigröße | 3.53 MB (σ=10.38) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 67 | 66.3%  █████████████ |
| `exe` | 13 | 12.9%  ██ |
| `zip` | 9 | 8.9%  █ |
| `ps1` | 8 | 7.9%  █ |
| `apk` | 3 | 3.0%   |
| `msi` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 49 | 48.5% |
| 2 | Mirai | 43 | 42.6% |
| 3 | njrat | 2 | 2.0% |
| 4 | GodPotato | 2 | 2.0% |
| 5 | Static AI - Suspicious ELF | 1 | 1.0% |
| 6 | ConnectWise | 1 | 1.0% |
| 7 | Prometei | 1 | 1.0% |
| 8 | RevStealer | 1 | 1.0% |
| 9 | JevilRAT | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Botnet/IoT | 48 | 47.5% | 93% |
| Linux-Malware | 16 | 15.8% | 45% |
| Ransomware | 8 | 7.9% | 75% |
| Windows-Malware | 8 | 7.9% | 35% |
| Andere / Unbekannt | 6 | 5.9% | 20% |
| Infostealer | 4 | 4.0% | 75% |
| RAT | 3 | 3.0% | 88% |
| Android-Malware | 3 | 3.0% | 45% |
| Trojaner | 2 | 2.0% | 75% |
| Loader | 2 | 2.0% | 75% |
| Post-Exploitation | 1 | 1.0% | 65% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 61 | 60.4% |
| 🟠 HOCH | 7 | 6.9% |
| 🟡 MITTEL | 27 | 26.7% |
| 🟢 NIEDRIG | 6 | 5.9% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [a852f890e33555…](https://bazaar.abuse.ch/sample/a852f890e33555e2ebcdf75f18c39276ec540adc38a76232be94acfecefab3f1/) | njrat | RAT | **89.7** | 🔴 KRITISCH | – | – | ? |
| [8b21d436059d3a…](https://bazaar.abuse.ch/sample/8b21d436059d3a4e7785ee489df97dd8f878517676a3315767bae6539b5772d1/) | unbekannt | Ransomware | **88.3** | 🔴 KRITISCH | – | – | ? |
| [aa5995febd5707…](https://bazaar.abuse.ch/sample/aa5995febd57076e6bbda3c48cafb037691bf082135aacef6039f525b3bbca24/) | unbekannt | Ransomware | **88.3** | 🔴 KRITISCH | – | – | ? |
| [f648c065266237…](https://bazaar.abuse.ch/sample/f648c06526623775da5d6364f461fe1ee8b1785daff2a9a3a027181c1f7a5eca/) | unbekannt | Ransomware | **88.3** | 🔴 KRITISCH | – | – | ? |
| [9543b3fd2abd27…](https://bazaar.abuse.ch/sample/9543b3fd2abd27f2526e52580b34fbc4d1023068c57dacb5e0cdfdc1c43429e7/) | unbekannt | Ransomware | **88.3** | 🔴 KRITISCH | – | – | ? |
| [c5811f21bb6a57…](https://bazaar.abuse.ch/sample/c5811f21bb6a57b98c0262bc05ef7174cafcb8af768f99f9c19711ac352d77e2/) | unbekannt | Ransomware | **88.3** | 🔴 KRITISCH | – | – | ? |
| [24c2ff30b5a8e1…](https://bazaar.abuse.ch/sample/24c2ff30b5a8e147211a3525a5f05d7ded16f96734917cc1ef6a2cd3e63fef17/) | unbekannt | Ransomware | **88.3** | 🔴 KRITISCH | – | – | ? |
| [e0b230eb7ec521…](https://bazaar.abuse.ch/sample/e0b230eb7ec52164bf1ecb3c8773e741fc8fdc3bfd58b57a6a01d6760f36b969/) | unbekannt | Ransomware | **88.3** | 🔴 KRITISCH | – | – | ? |
| [2881eb73e8f8e0…](https://bazaar.abuse.ch/sample/2881eb73e8f8e065a828b58a68f571b99fbf052e359db2ef14cea387f18a474e/) | unbekannt | Ransomware | **88.3** | 🔴 KRITISCH | – | – | ? |
| [6efbcb2df7d602…](https://bazaar.abuse.ch/sample/6efbcb2df7d6025f695a8bfaf81afcc2fc22028fb81e15ec361f7dd649af6986/) | Static AI - Suspicious | Post-Exploitat | **86.7** | 🔴 KRITISCH | 2.7% | ⚠️ KAUM ERKANNT | ✗ |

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

**Microsoft Defender (Pflicht-Check):** 81.0% Erkennungsrate (6878/8490 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.0% | 6878/8490 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.4% | 6574/8490 |
| 6 | Ad-Aware | 75.0% | 3/4 |
| 7 | Kaspersky | 74.8% | 6349/8489 |
| 8 | Google | 71.3% | 6049/8486 |
| 9 | Rising | 68.6% | 5826/8490 |
| 10 | Tamiza | 66.2% | 129/195 |
| 11 | Varist | 66.0% | 5599/8485 |
| 12 | Tencent | 65.0% | 5373/8264 |
| 13 | Avast | 64.7% | 5489/8486 |
| 14 | AVG | 64.7% | 5489/8485 |
| 15 | huorong | 61.1% | 5186/8481 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 75 | 74.3% |
| 🪟 Windows | 14 | 13.9% |
| 📦 Archiv | 9 | 8.9% |
| 🤖 Android | 3 | 3.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 94 | 93.1% |
| APK-Sideloading | 3 | 3.0% |
| MaaS-Loader | 3 | 3.0% |
| Trojanisierte Software | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 37 | 36.6% |
| 2 | 🇺🇸 US | 21 | 20.8% |
| 3 | 🇳🇱 NL | 13 | 12.9% |
| 4 | 🌐 MY | 9 | 8.9% |
| 5 | 🇨🇦 CA | 8 | 7.9% |
| 6 | 🇭🇺 HU | 6 | 5.9% |
| 7 | 🇫🇷 FR | 3 | 3.0% |
| 8 | 🇯🇵 JP | 2 | 2.0% |
| 9 | 🇧🇷 BR | 1 | 1.0% |
| 10 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 46 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 44 |
| Lateral Movement | 44 |
| Command and Control | 2 |
| Collection | 2 |

<details><summary>a852f890e33555e2ebcd… – njrat | 🔴 KRITISCH 89.7/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [6efbcb2df7d6025f695a…](https://bazaar.abuse.ch/sample/6efbcb2df7d6025f695a8bfaf81afcc2fc22028fb81e15ec361f7dd649af6986/)

- **Familie:** Static AI - Suspicious ELF
- **Erkannt von:** 2 von 74 Engines (2.7%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** Static AI - Suspicious ELF
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (2/74):**

| Engine | Erkannter Name |
|--------|----------------|
| SentinelOne | `Static AI - Suspicious ELF` |
| alibabacloud | `Backdoor:Linux/metasploit.opcodes` |

### [ab84d049b2f1da587afe…](https://bazaar.abuse.ch/sample/ab84d049b2f1da587afe03716a9bad325a8ccd624394e3884ec74b705419da62/)

- **Familie:** Mirai
- **Erkannt von:** 28 von 74 Engines (37.8%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Gen:Variant.Linux.Mirai.33
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Gen:Variant.Linux.Mirai.33`

**Erkennende Engines (28/74):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Gen:Variant.Linux.Mirai.33` |
| AVG | `ELF:Mirai-BYP [Trj]` |
| AhnLab-V3 | `Trojan/Linux.Mirai.SE302` |
| Arcabit | `Trojan.Linux.Mirai.33` |
| Avast | `ELF:Mirai-BYP [Trj]` |
| Avast-Mobile | `ELF:Mirai-AQY [Trj]` |
| Avira | `EXP/ELF.Mirai.D` |
| BitDefender 🛡️ | `Gen:Variant.Linux.Mirai.33` |
| CTX | `elf.unknown.mirai` |
| ClamAV | `Unix.Trojan.Gafgyt-6981160-0` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.Mirai.9821` |
| ESET-NOD32 | `Linux/Mirai.FKU trojan` |
| Emsisoft | `Gen:Variant.Linux.Mirai.33 (B)` |
| F-Secure | `Exploit.EXP/ELF.Mirai.D` |
| Fortinet | `ELF/Fodcha.080F!tr` |
| GData | `Gen:Variant.Linux.Mirai.33` |
| Kaspersky | `HEUR:Backdoor.Linux.Mirai.gen` |
| Kingsoft | `Linux.Backdoor.elf.2023761` |
| MicroWorld-eScan | `Gen:Variant.Linux.Mirai.33` |
| Microsoft 🛡️ | `Backdoor:Linux/Gafgyt.BA!xp` |
| Rising | `Backdoor.Gafgyt/Linux!1.DE80 (CLASSIC)` |
| SentinelOne | `Static AI - Malicious ELF` |
| Tamiza | `Trojan:Linux/IotBotnet.T3` |
| Tencent | `Backdoor.Linux.Zhtrap.dhyra` |
| VIPRE | `Gen:Variant.Linux.Mirai.33` |
| alibabacloud | `DDoS:Linux/Mirai` |
| huorong | `Trojan/Linux.Mirai.f` |

### [56c90567100ebbbef0a0…](https://bazaar.abuse.ch/sample/56c90567100ebbbef0a05d0fc9c28b2658b928cc36ad6a03557b4cd7a0c4111a/)

- **Familie:** Mirai
- **Erkannt von:** 0 von 74 Engines (0.0%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** –
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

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

- **elf** (67×)
- **Mirai** (33×)
- **honeypot** (14×)
- **upx-dec** (12×)
- **exe** (12×)
- **upx** (10×)
- **Torii** (10×)
- **zip** (9×)
- **gunlib** (8×)
- **nemesiis** (8×)
- **powershell** (8×)
- **ps1** (8×)
- **ransomware** (8×)
- **mirai** (7×)
- **DDoS** (5×)

## Änderungen – 24h-Vergleich

- ↑ **unbekannt** +11 (38→49)
- ↓ **Mirai** -4 (47→43)
- neu: **GodPotato** (2)
- neu: **Static AI - Suspicious ELF** (1)
- ↓ **Prometei** -3 (4→1)
- neu: **RevStealer** (1)
- neu: **JevilRAT** (1)
- weg: **Snowlight** (war 2)

## Änderungen – 7d-Vergleich

- ↑ **unbekannt** +6 (43→49)
- ↑ **Mirai** +5 (38→43)
- ↑ **njrat** +1 (1→2)
- neu: **GodPotato** (2)
- neu: **Static AI - Suspicious ELF** (1)
- ↓ **Prometei** -4 (5→1)
- neu: **RevStealer** (1)
- neu: **JevilRAT** (1)
- weg: **VisionBot** (war 2)
- weg: **FunStealer** (war 3)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 3.535 MB |
| σ Dateigröße | 10.380 MB |
| Ø Risiko-Score | 68.6/100 |
| Ø Klassifikations-Konfidenz | 71.7% |
| Samples mit VT | 4/101 |
| Samples mit MITRE | 46/101 |
| Eindeutige Familien | 9 |
| Eindeutige Tags | 60 |
| Unbekannte Familien | 6 (5.9%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 23:24 | [63bbf541830c…](https://bazaar.abuse.ch/sample/63bbf541830cb831a9fb53a275fd8335ab31c0e25781da502279e96efd7beedd/) | `elf` | unbekannt | 43.3 | – | – | 🇳🇱NL |
| 23:23 | [3a544d5fe6f6…](https://bazaar.abuse.ch/sample/3a544d5fe6f6f46141ee58b70cf9f0af9117bdc2fd06243c241474049b714d61/) | `elf` | unbekannt | 83.6 | – | – | 🌐MY |
| 23:20 | [a852f890e335…](https://bazaar.abuse.ch/sample/a852f890e33555e2ebcdf75f18c39276ec540adc38a76232be94acfecefab3f1/) | `exe` | njrat | 89.7 | – | – | 🇳🇱NL |
| 23:06 | [6efbcb2df7d6…](https://bazaar.abuse.ch/sample/6efbcb2df7d6025f695a8bfaf81afcc2fc22028fb81e15ec361f7dd649af6986/) | `elf` | Static AI - Suspicious | 86.7 | 2.7% | ⚠️ KAUM ERKANNT | 🇩🇪DE |
| 23:06 | [0b20e5f90316…](https://bazaar.abuse.ch/sample/0b20e5f903163bd5ed2b2654505925f4910e5857bf5782fa6fb7e106226aa059/) | `elf` | unbekannt | 43.0 | – | – | 🇩🇪DE |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 26.12.2026 23:27 UTC*