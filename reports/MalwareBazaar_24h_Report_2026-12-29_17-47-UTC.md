# MalwareBazaar – 29.12.2026 17:47 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `93ef52eef6e78c673491…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **58** |
| Höchster Score | **89.8/100** – c92c40b3eded6129… |
| Häufigste Familie | **unbekannt** (56x) |
| Häufigster Typ | **elf** (36x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 4 Samples |
| MITRE gemappt | 27 Samples |
| Ø Dateigröße | 4.97 MB (σ=7.98) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 36 | 35.6%  ███████ |
| `exe` | 23 | 22.8%  ████ |
| `apk` | 19 | 18.8%  ███ |
| `sh` | 17 | 16.8%  ███ |
| `zip` | 2 | 2.0%   |
| `ps1` | 2 | 2.0%   |
| `vhd` | 1 | 1.0%   |
| `dll` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 56 | 55.4% |
| 2 | Mirai | 26 | 25.7% |
| 3 | EfsPotato | 3 | 3.0% |
| 4 | CoinMiner | 1 | 1.0% |
| 5 | ValleyRAT | 1 | 1.0% |
| 6 | HextekoStealer | 1 | 1.0% |
| 7 | Booba | 1 | 1.0% |
| 8 | BazaarLab | 1 | 1.0% |
| 9 | RedteStealer | 1 | 1.0% |
| 10 | LuxiStealer | 1 | 1.0% |
| 11 | SantaXStealer | 1 | 1.0% |
| 12 | Ladvix | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Botnet/IoT | 26 | 25.7% | 95% |
| RAT | 19 | 18.8% | 76% |
| Windows-Malware | 14 | 13.9% | 35% |
| Andere / Unbekannt | 13 | 12.9% | 20% |
| Linux-Malware | 9 | 8.9% | 45% |
| Post-Exploitation | 7 | 6.9% | 75% |
| Infostealer | 6 | 5.9% | 75% |
| Android-Malware | 3 | 3.0% | 45% |
| Skript/Dropper | 2 | 2.0% | 35% |
| Cryptominer | 1 | 1.0% | 75% |
| Ransomware | 1 | 1.0% | 75% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 58 | 57.4% |
| 🟠 HOCH | 3 | 3.0% |
| 🟡 MITTEL | 27 | 26.7% |
| 🟢 NIEDRIG | 13 | 12.9% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [c92c40b3eded61…](https://bazaar.abuse.ch/sample/c92c40b3eded6129e555a3aae8da5ae19a509ef589dcd2da63ecc9598d38526d/) | unbekannt | Post-Exploitat | **89.8** | 🔴 KRITISCH | 0.0% | ⚠️ KAUM ERKANNT | ✗ |
| [852b8a41897a47…](https://bazaar.abuse.ch/sample/852b8a41897a47f51a38412c8f21a1bebd5de9e7a10a073163f1f9ebda29c522/) | unbekannt | Post-Exploitat | **89.5** | 🔴 KRITISCH | 0.0% | ⚠️ KAUM ERKANNT | ✗ |
| [dca917e905326c…](https://bazaar.abuse.ch/sample/dca917e905326c0634e622833652513757ab40fd693700b5ae5679c2abedf73b/) | Booba | Ransomware | **88.2** | 🔴 KRITISCH | – | – | ? |
| [0407d82cdccae8…](https://bazaar.abuse.ch/sample/0407d82cdccae83f0605726164d69ffecd119f073df3b87c736715075b6fcbc8/) | unbekannt | Post-Exploitat | **86.6** | 🔴 KRITISCH | – | – | ? |
| [dac3431b2eac8b…](https://bazaar.abuse.ch/sample/dac3431b2eac8bdcf84d9cb22819559b2f4216e548f00b6112cb6ddc0c9079b4/) | unbekannt | Post-Exploitat | **86.3** | 🔴 KRITISCH | – | – | ? |
| [f62276c1306239…](https://bazaar.abuse.ch/sample/f62276c13062392f16dff4a68f961c77c950c287c83e8239140dac3c29d20a58/) | unbekannt | Post-Exploitat | **86.2** | 🔴 KRITISCH | – | – | ? |
| [a6458f576d3aa7…](https://bazaar.abuse.ch/sample/a6458f576d3aa7a56585ce6b57751185179bba784fa481665e52bf8fb6413e9a/) | unbekannt | Post-Exploitat | **85.9** | 🔴 KRITISCH | – | – | ? |
| [e0ef449997c68e…](https://bazaar.abuse.ch/sample/e0ef449997c68eb032741cf8e60f8cdaf8cc1d9eeb7d717232e1401c43bff817/) | unbekannt | Post-Exploitat | **85.6** | 🔴 KRITISCH | – | – | ? |
| [751dbfcc7dc7a6…](https://bazaar.abuse.ch/sample/751dbfcc7dc7a69d998d8de38247b0f6f03184db53cd9f0c1b017350fe8af0c3/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |
| [474e1cd30c834b…](https://bazaar.abuse.ch/sample/474e1cd30c834ba5ed7e50dbcf0fb0d4ce41a10b8c5725c99986c0e53f09fe25/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.0% Erkennungsrate (6907/8529 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.0% | 6907/8529 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.4% | 6599/8529 |
| 6 | Ad-Aware | 75.0% | 3/4 |
| 7 | Kaspersky | 74.7% | 6373/8528 |
| 8 | Google | 71.3% | 6075/8525 |
| 9 | Rising | 68.6% | 5848/8529 |
| 10 | Tamiza | 67.5% | 156/231 |
| 11 | Varist | 66.0% | 5623/8524 |
| 12 | Tencent | 65.0% | 5394/8303 |
| 13 | AVG | 64.7% | 5511/8524 |
| 14 | Avast | 64.6% | 5511/8525 |
| 15 | huorong | 61.1% | 5209/8520 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 53 | 52.5% |
| 🪟 Windows | 26 | 25.7% |
| 🤖 Android | 19 | 18.8% |
| 📦 Archiv | 2 | 2.0% |
| ❓ Unbekannt | 1 | 1.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 80 | 79.2% |
| APK-Sideloading | 19 | 18.8% |
| MaaS-Loader | 2 | 2.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇺🇸 US | 40 | 39.6% |
| 2 | 🇩🇪 DE | 29 | 28.7% |
| 3 | 🇭🇺 HU | 10 | 9.9% |
| 4 | 🇫🇷 FR | 9 | 8.9% |
| 5 | 🌐 MY | 7 | 6.9% |
| 6 | 🇳🇱 NL | 5 | 5.0% |
| 7 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 27 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 26 |
| Lateral Movement | 26 |
| Command and Control | 1 |
| Collection | 1 |


## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [c92c40b3eded6129e555…](https://bazaar.abuse.ch/sample/c92c40b3eded6129e555a3aae8da5ae19a509ef589dcd2da63ecc9598d38526d/)

- **Familie:** unbekannt
- **Erkannt von:** 0 von 74 Engines (0.0%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** –
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

### [852b8a41897a47f51a38…](https://bazaar.abuse.ch/sample/852b8a41897a47f51a38412c8f21a1bebd5de9e7a10a073163f1f9ebda29c522/)

- **Familie:** unbekannt
- **Erkannt von:** 0 von 74 Engines (0.0%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** –
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

### [d63836978a3d2534f0ea…](https://bazaar.abuse.ch/sample/d63836978a3d2534f0ea1206ca12502b77b965fcfed2958d327353071b6bbf91/)

- **Familie:** unbekannt
- **Erkannt von:** 0 von 72 Engines (0.0%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** –
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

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

- **elf** (28×)
- **Mirai** (25×)
- **exe** (21×)
- **apk** (19×)
- **TAJAPPS** (19×)
- **honeypot** (16×)
- **sh** (12×)
- **signed** (10×)
- **cowrie** (8×)
- **ssh** (8×)
- **GhostBatRAT** (8×)
- **RatHat** (7×)
- **VC2** (7×)
- **Torii** (7×)
- **LBG1** (6×)

## Änderungen – 24h-Vergleich

- ↑ **unbekannt** +2 (54→56)
- ↓ **Mirai** -3 (29→26)
- neu: **EfsPotato** (3)
- neu: **CoinMiner** (1)
- neu: **ValleyRAT** (1)
- neu: **HextekoStealer** (1)
- neu: **Booba** (1)
- neu: **BazaarLab** (1)
- neu: **RedteStealer** (1)
- neu: **LuxiStealer** (1)
- weg: **SilentNet** (war 2)

## Änderungen – 7d-Vergleich

- ↑ **unbekannt** +8 (48→56)
- ↓ **Mirai** -11 (37→26)
- neu: **EfsPotato** (3)
- neu: **ValleyRAT** (1)
- neu: **HextekoStealer** (1)
- neu: **Booba** (1)
- neu: **BazaarLab** (1)
- neu: **RedteStealer** (1)
- neu: **LuxiStealer** (1)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 4.974 MB |
| σ Dateigröße | 7.982 MB |
| Ø Risiko-Score | 63.9/100 |
| Ø Klassifikations-Konfidenz | 63.4% |
| Samples mit VT | 4/101 |
| Samples mit MITRE | 27/101 |
| Eindeutige Familien | 19 |
| Eindeutige Tags | 53 |
| Unbekannte Familien | 13 (12.9%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 17:45 | [0d4b81028b12…](https://bazaar.abuse.ch/sample/0d4b81028b12f248ac87a83011e178e6b0dbcd36fe4ea8c494eff70df90a8a2f/) | `zip` | unbekannt | 32.7 | – | – | 🌐HU |
| 17:44 | [980b8e0ec63e…](https://bazaar.abuse.ch/sample/980b8e0ec63e94bba6ead495419ccb89b57ac361cad0a809406d602c4c9b0a5e/) | `sh` | unbekannt | 32.7 | – | – | 🌐HU |
| 17:43 | [34b55401bdc8…](https://bazaar.abuse.ch/sample/34b55401bdc8a1d13f6ebe80751a47964b71ff9717dd1140978d605c384fddf8/) | `apk` | unbekannt | 81.2 | – | – | 🇺🇸US |
| 17:42 | [d99f1d78c77e…](https://bazaar.abuse.ch/sample/d99f1d78c77e1a8985a736e8ba4d1131edfe4bcf7e5fabe64e50e07305f03212/) | `zip` | unbekannt | 32.7 | – | – | 🌐HU |
| 17:40 | [7b938d8da88d…](https://bazaar.abuse.ch/sample/7b938d8da88d640cd19428577074aeb5a32e1d7651044deab773f54543ded27e/) | `sh` | unbekannt | 32.6 | – | – | 🌐HU |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 29.12.2026 17:47 UTC*