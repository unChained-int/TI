# MalwareBazaar – 02.12.2026 15:59 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `8c7f234429d2abf24af3…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **2** |
| Höchster Score | **84.2/100** – 82d01fecf1800d34… |
| Häufigste Familie | **unbekannt** (96x) |
| Häufigster Typ | **exe** (95x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 5 Samples |
| MITRE gemappt | 1 Samples |
| Ø Dateigröße | 1.49 MB (σ=2.94) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `exe` | 95 | 94.1%  ██████████████████ |
| `dll` | 5 | 5.0%   |
| `elf` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 96 | 95.0% |
| 2 | Malware | 2 | 2.0% |
| 3 | win/malicious_confidence_90% ( | 1 | 1.0% |
| 4 | Trojan.GenericKD.79079530 | 1 | 1.0% |
| 5 | njrat | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Windows-Malware | 97 | 96.0% | 35% |
| Trojaner | 2 | 2.0% | 65% |
| Linux-Malware | 1 | 1.0% | 45% |
| RAT | 1 | 1.0% | 95% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 2 | 2.0% |
| 🟠 HOCH | 2 | 2.0% |
| 🟡 MITTEL | 97 | 96.0% |
| 🟢 NIEDRIG | 0 | 0.0% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [82d01fecf1800d…](https://bazaar.abuse.ch/sample/82d01fecf1800d344f4c2334bbb333f83953ef71392d7e80738bc763f0c326d2/) | Malware | Trojaner | **84.2** | 🔴 KRITISCH | 4.1% | ⚠️ KAUM ERKANNT | ✗ |
| [856b2549dac66b…](https://bazaar.abuse.ch/sample/856b2549dac66bffcae3ffb52746d59d7ffff1f8b2ca4aca62e5cdcd3d4b3789/) | Trojan.GenericKD.79079 | Trojaner | **81.1** | 🔴 KRITISCH | 16.4% | 🟡 SCHWACH ERKANNT | ✓ |
| [8c7f234429d2ab…](https://bazaar.abuse.ch/sample/8c7f234429d2abf24af3dc8f3eba810ac07596d04f93e040e6c4a7c031a76f69/) ⭐ | njrat | RAT | **65.0** | 🟠 HOCH | 74.0% | ✅ GUT ERKANNT | ✓ |
| [adcd12f4a61ae5…](https://bazaar.abuse.ch/sample/adcd12f4a61ae56f1105cc649b818c95b068ae25085c33466b02861a7801cf16/) | win/malicious_confiden | Windows-Malwar | **55.3** | 🟠 HOCH | 2.7% | ⚠️ KAUM ERKANNT | ✗ |
| [8ae92b82dca20f…](https://bazaar.abuse.ch/sample/8ae92b82dca20f1753d3641fcc2172691e91c934f4fa1b3b0b6f788544827056/) | Malware | Windows-Malwar | **52.8** | 🟡 MITTEL | 12.3% | 🟡 SCHWACH ERKANNT | ✗ |
| [9bd60b30e4d103…](https://bazaar.abuse.ch/sample/9bd60b30e4d103128c9eadc97b5f47d8c0c8aeef478ad0fc92a3a3fa48b8c23b/) | unbekannt | Linux-Malware | **43.3** | 🟡 MITTEL | – | – | ? |
| [b0e1842e4a0358…](https://bazaar.abuse.ch/sample/b0e1842e4a0358025f3313a049c468024a23eadd24c6ea87263eb5f2189d06c5/) | unbekannt | Windows-Malwar | **39.1** | 🟡 MITTEL | – | – | ? |
| [ae4eff561df154…](https://bazaar.abuse.ch/sample/ae4eff561df154ca7089cc9b8a767bddeb8f24651c247cd7e65fc574938eb971/) | unbekannt | Windows-Malwar | **39.1** | 🟡 MITTEL | – | – | ? |
| [ae39d15fcef31d…](https://bazaar.abuse.ch/sample/ae39d15fcef31d3fe9644813173c9c25e9055529d36eb84d65ba975c80426f7e/) | unbekannt | Windows-Malwar | **39.1** | 🟡 MITTEL | – | – | ? |
| [a9fba8a72e0148…](https://bazaar.abuse.ch/sample/a9fba8a72e0148b17cb781dfd8b0967f86606fb6ab8b680a6a5d8f444aba57a9/) | unbekannt | Windows-Malwar | **39.1** | 🟡 MITTEL | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.2% Erkennungsrate (6672/8218 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.0% | 23/25 |
| 2 | Microsoft 🛡️ | 81.2% | 6672/8218 |
| 3 | McAfee-GW-Edition | 80.0% | 4/5 |
| 4 | MAX | 80.0% | 8/10 |
| 5 | ESET-NOD32 | 77.5% | 6370/8218 |
| 6 | Kaspersky | 75.4% | 6195/8217 |
| 7 | Ad-Aware | 75.0% | 3/4 |
| 8 | Google | 71.3% | 5856/8214 |
| 9 | Rising | 68.7% | 5645/8218 |
| 10 | Varist | 66.2% | 5433/8213 |
| 11 | Tencent | 65.3% | 5222/7992 |
| 12 | Avast | 65.0% | 5342/8214 |
| 13 | AVG | 65.0% | 5342/8213 |
| 14 | McAfeeD | 61.2% | 5028/8210 |
| 15 | huorong | 61.1% | 5017/8210 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 98 | 97.0% |
| 🪟 Windows | 3 | 3.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 101 | 100.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇺🇸 US | 97 | 96.0% |
| 2 | 🇳🇱 NL | 2 | 2.0% |
| 3 | 🌐 EG | 1 | 1.0% |
| 4 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 1 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Command and Control | 1 |
| Collection | 1 |

<details><summary>8c7f234429d2abf24af3… ⭐ WOCHEN-SAMPLE – njrat | 🟠 HOCH 65.0/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [adcd12f4a61ae56f1105…](https://bazaar.abuse.ch/sample/adcd12f4a61ae56f1105cc649b818c95b068ae25085c33466b02861a7801cf16/)

- **Familie:** win/malicious_confidence_90% (
- **Erkannt von:** 2 von 73 Engines (2.7%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** win/malicious_confidence_90% (D)
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (2/73):**

| Engine | Erkannter Name |
|--------|----------------|
| CrowdStrike | `win/malicious_confidence_90% (D)` |
| Trapmine | `suspicious.low.ml.score` |

### [8ae92b82dca20f1753d3…](https://bazaar.abuse.ch/sample/8ae92b82dca20f1753d3641fcc2172691e91c934f4fa1b3b0b6f788544827056/)

- **Familie:** Malware
- **Erkannt von:** 9 von 73 Engines (12.3%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** W32.Malware.644A91AF
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (9/73):**

| Engine | Erkannter Name |
|--------|----------------|
| APEX | `Malicious` |
| Bkav | `W32.Malware.644A91AF` |
| CrowdStrike | `win/malicious_confidence_90% (D)` |
| Cynet | `Malicious (score: 100)` |
| DeepInstinct | `MALICIOUS` |
| Elastic | `malicious (high confidence)` |
| Kaspersky | `UDS:Trojan.Win32.GenericML.xnet` |
| SentinelOne | `Static AI - Suspicious PE` |
| Symantec | `ML.Attribute.HighConfidence` |

### [856b2549dac66bffcae3…](https://bazaar.abuse.ch/sample/856b2549dac66bffcae3ffb52746d59d7ffff1f8b2ca4aca62e5cdcd3d4b3789/)

- **Familie:** Trojan.GenericKD.79079530
- **Erkannt von:** 12 von 73 Engines (16.4%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Trojan.GenericKD.79079530
- **VT-Reputation:** 0
- **Microsoft Defender:** ✓ **JA** – `Trojan.GenericKD.79079530`

**Erkennende Engines (12/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Trojan.GenericKD.79079530` |
| Arcabit | `Trojan.Generic.D4B6A86A` |
| BitDefender 🛡️ | `Trojan.GenericKD.79079530` |
| Bkav | `W32.Malware.982D5177` |
| CTX | `dll.trojan.generic` |
| CrowdStrike | `win/malicious_confidence_70% (D)` |
| Cynet | `Malicious (score: 100)` |
| Emsisoft | `Trojan.GenericKD.79079530 (B)` |
| GData | `Trojan.GenericKD.79079530` |
| Kaspersky | `Trojan.Win64.Agentb.ljgb` |
| MicroWorld-eScan | `Trojan.GenericKD.79079530` |
| VIPRE | `Trojan.GenericKD.79079530` |

### [82d01fecf1800d344f4c…](https://bazaar.abuse.ch/sample/82d01fecf1800d344f4c2334bbb333f83953ef71392d7e80738bc763f0c326d2/)

- **Familie:** Malware
- **Erkannt von:** 3 von 73 Engines (4.1%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** W32.Malware.DE8DCAD5
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (3/73):**

| Engine | Erkannter Name |
|--------|----------------|
| AhnLab-V3 | `Trojan/Win.GoShell.C5768264` |
| Bkav | `W32.Malware.DE8DCAD5` |
| DeepInstinct | `MALICIOUS` |

### [8c7f234429d2abf24af3…](https://bazaar.abuse.ch/sample/8c7f234429d2abf24af3dc8f3eba810ac07596d04f93e040e6c4a7c031a76f69/) ⭐ **WOCHEN-SAMPLE**

- **Familie:** njrat
- **Erkannt von:** 54 von 73 Engines (74.0%)
- **Erkennungsqualität:** ✅ GUT ERKANNT
- **Häufigster Name:** Gen:Heur.MSIL.Krypt.!cdmip!.2
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Gen:Heur.MSIL.Krypt.!cdmip!.2`

**Erkennende Engines (54/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Spyware.GenericAD.Agent` |
| APEX | `Malicious` |
| AhnLab-V3 | `Malware/Gen.RL_Reputation.C4341029` |
| Antiy-AVL | `Trojan/MSIL.Bladabindi` |
| Arcabit | `Trojan.MSIL.Krypt.!cdmip!.2` |
| Avira | `TR/Dropper.Gen` |
| BitDefender 🛡️ | `Gen:Heur.MSIL.Krypt.!cdmip!.2` |
| Bkav | `W32.Malware.596430E` |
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
| Sophos | `Troj/MSIL-TMU` |
| Symantec | `Backdoor.Ratenjay!gen3` |
| Tencent | `Trojan.Msil.Bladabindi.16009413` |
| Trapmine | `malicious.moderate.ml.score` |
| TrendMicro-HouseCall | `Trojan.Win32.VSX.PE04CAR` |
| VBA32 | `Trojan.MSIL.Bladabindi.Heur` |
| VIPRE | `Gen:Heur.MSIL.Krypt.!cdmip!.2` |
| Varist | `W32/Bladabindi.HK.gen!Eldorado` |
| ViRobot | `Trojan.Win.Z.Bladabindi.21504.WX` |
| VirIT | `Trojan.Win32.MSIL_Heur.A` |
| Webroot | `W32.Malware.gen` |
| ZoneAlarm | `Troj/MSIL-TMU` |
| alibabacloud | `Trojan:MSIL/Bladabindi.HTZ2XJC` |
| huorong | `Trojan/MSIL.Agent.q` |


## Top Tags

- **GitDoor** (97×)
- **ShadowCloud** (97×)
- **exe** (94×)
- **dll** (5×)
- **signed** (3×)
- **upx-dec** (2×)
- **upx** (2×)
- **elf** (1×)

## Änderungen – 24h-Vergleich

- ↑ **unbekannt** +57 (39→96)
- neu: **Malware** (2)
- neu: **win/malicious_confidence_90% (** (1)
- neu: **Trojan.GenericKD.79079530** (1)
- weg: **Mirai** (war 31)
- weg: **Prometei** (war 8)
- weg: **RemcosRAT** (war 6)
- weg: **CoinMiner** (war 3)
- weg: **Efimer** (war 2)
- weg: **Gafgyt** (war 2)

## Änderungen – 7d-Vergleich

- ↑ **unbekannt** +57 (39→96)
- neu: **Malware** (2)
- neu: **win/malicious_confidence_90% (** (1)
- neu: **Trojan.GenericKD.79079530** (1)
- weg: **RemcosRAT** (war 2)
- weg: **WARDENStealer** (war 2)
- weg: **Prometei** (war 9)
- weg: **Mirai** (war 19)
- weg: **CatStorm** (war 2)
- weg: **Snowlight** (war 2)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 1.493 MB |
| σ Dateigröße | 2.938 MB |
| Ø Risiko-Score | 40.5/100 |
| Ø Klassifikations-Konfidenz | 36.3% |
| Samples mit VT | 5/101 |
| Samples mit MITRE | 1/101 |
| Eindeutige Familien | 5 |
| Eindeutige Tags | 8 |
| Unbekannte Familien | 0 (0.0%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 15:58 | [b0e1842e4a03…](https://bazaar.abuse.ch/sample/b0e1842e4a0358025f3313a049c468024a23eadd24c6ea87263eb5f2189d06c5/) | `exe` | unbekannt | 39.1 | – | – | 🇺🇸US |
| 15:58 | [ae4eff561df1…](https://bazaar.abuse.ch/sample/ae4eff561df154ca7089cc9b8a767bddeb8f24651c247cd7e65fc574938eb971/) | `exe` | unbekannt | 39.1 | – | – | 🇺🇸US |
| 15:58 | [ae39d15fcef3…](https://bazaar.abuse.ch/sample/ae39d15fcef31d3fe9644813173c9c25e9055529d36eb84d65ba975c80426f7e/) | `exe` | unbekannt | 39.1 | – | – | 🇺🇸US |
| 15:58 | [adcd12f4a61a…](https://bazaar.abuse.ch/sample/adcd12f4a61ae56f1105cc649b818c95b068ae25085c33466b02861a7801cf16/) | `exe` | win/malicious_confiden | 55.3 | 2.7% | ⚠️ KAUM ERKANNT | 🇺🇸US |
| 15:58 | [a9fba8a72e01…](https://bazaar.abuse.ch/sample/a9fba8a72e0148b17cb781dfd8b0967f86606fb6ab8b680a6a5d8f444aba57a9/) | `dll` | unbekannt | 39.1 | – | – | 🇺🇸US |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 02.12.2026 15:59 UTC*