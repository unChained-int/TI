# MalwareBazaar – 06.12.2026 21:40 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `8c7f234429d2abf24af3…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **68** |
| Höchster Score | **97.5/100** – c9bfb814fd2ef4e3… |
| Häufigste Familie | **unbekannt** (62x) |
| Häufigster Typ | **exe** (60x) |
| Hauptplattform | **Windows** |
| VT-angereichert | 4 Samples |
| MITRE gemappt | 8 Samples |
| Ø Dateigröße | 4.43 MB (σ=9.10) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `exe` | 60 | 59.4%  ███████████ |
| `elf` | 22 | 21.8%  ████ |
| `dll` | 9 | 8.9%  █ |
| `apk` | 5 | 5.0%   |
| `zip` | 2 | 2.0%   |
| `sh` | 1 | 1.0%   |
| `jar` | 1 | 1.0%   |
| `js` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 62 | 61.4% |
| 2 | CoinMiner | 11 | 10.9% |
| 3 | WARDENStealer | 5 | 5.0% |
| 4 | RemcosRAT | 4 | 4.0% |
| 5 | njrat | 3 | 3.0% |
| 6 | RustyStealer | 3 | 3.0% |
| 7 | FunStealer | 2 | 2.0% |
| 8 | SalatStealer | 2 | 2.0% |
| 9 | WannaCry | 1 | 1.0% |
| 10 | Snowlight | 1 | 1.0% |
| 11 | AgentTesla | 1 | 1.0% |
| 12 | Meterpreter | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| RAT | 34 | 33.7% | 80% |
| Infostealer | 32 | 31.7% | 75% |
| Cryptominer | 13 | 12.9% | 75% |
| Linux-Malware | 6 | 5.9% | 45% |
| Windows-Malware | 5 | 5.0% | 35% |
| Loader | 5 | 5.0% | 75% |
| Andere / Unbekannt | 2 | 2.0% | 20% |
| Ransomware | 1 | 1.0% | 95% |
| Android-Malware | 1 | 1.0% | 45% |
| Worm | 1 | 1.0% | 75% |
| Backdoor | 1 | 1.0% | 95% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 68 | 67.3% |
| 🟠 HOCH | 19 | 18.8% |
| 🟡 MITTEL | 12 | 11.9% |
| 🟢 NIEDRIG | 2 | 2.0% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [c9bfb814fd2ef4…](https://bazaar.abuse.ch/sample/c9bfb814fd2ef4e30eb14a7e1af2eb86f3e0559c19edfab0b69876d9d00be0f3/) | WannaCry | Ransomware | **97.5** | 🔴 KRITISCH | – | – | ? |
| [5a6d58af263762…](https://bazaar.abuse.ch/sample/5a6d58af2637624f27f59d3cfd984a2c493046d7f6b7fbc61f7d01703ae7d328/) | Gh0stRAT | Backdoor | **91.5** | 🔴 KRITISCH | – | – | ? |
| [d7b92107d726a8…](https://bazaar.abuse.ch/sample/d7b92107d726a811ed275593cb87a62b1a9583ec310daae96179e9bd2d800d6f/) | njrat | RAT | **89.4** | 🔴 KRITISCH | – | – | ? |
| [72b817b0b8c934…](https://bazaar.abuse.ch/sample/72b817b0b8c93455d5aae4cee394752e141b974ffd8b1ad27b70d567d5e15554/) | RemcosRAT | RAT | **88.2** | 🔴 KRITISCH | – | – | ? |
| [24d75b6886bb29…](https://bazaar.abuse.ch/sample/24d75b6886bb29d84babcaba9652ae035b881db7f31a3174f0ca6b34593ec554/) | RemcosRAT | RAT | **88.2** | 🔴 KRITISCH | – | – | ? |
| [f79c694c4940bb…](https://bazaar.abuse.ch/sample/f79c694c4940bbef1d27bd87edeb02da1805dc9a7004ed0d09de7cbe635e01bd/) | njrat | RAT | **88.2** | 🔴 KRITISCH | – | – | ? |
| [fe843c1df14b35…](https://bazaar.abuse.ch/sample/fe843c1df14b35c160f6e469e1694cdd54ffd0a00ce16bfba4cd3a7329fb0c52/) | RemcosRAT | RAT | **88.1** | 🔴 KRITISCH | – | – | ? |
| [d1c71cef771185…](https://bazaar.abuse.ch/sample/d1c71cef77118503a879c2910e5b9ed7d8831832c98f4dc333130a964c10983c/) | RemcosRAT | RAT | **88.1** | 🔴 KRITISCH | – | – | ? |
| [55e4933cb9dc5e…](https://bazaar.abuse.ch/sample/55e4933cb9dc5edc502ec6b0f6475cc80a51a69666119dca4e48b5fe3a870cc6/) | XWorm | RAT | **88.1** | 🔴 KRITISCH | – | – | ? |
| [97d2b5e10bd366…](https://bazaar.abuse.ch/sample/97d2b5e10bd366dc10906f09b911384397d5fb41aa00be87614f704a2f34d20a/) | unbekannt | RAT | **85.1** | 🔴 KRITISCH | 0.0% | ⚠️ KAUM ERKANNT | ✗ |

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

**Microsoft Defender (Pflicht-Check):** 81.1% Erkennungsrate (6700/8260 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.1% | 6700/8260 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.5% | 6398/8260 |
| 6 | Kaspersky | 75.3% | 6223/8259 |
| 7 | Ad-Aware | 75.0% | 3/4 |
| 8 | Google | 71.3% | 5884/8256 |
| 9 | Rising | 68.6% | 5670/8260 |
| 10 | Varist | 66.1% | 5459/8255 |
| 11 | Tencent | 65.3% | 5246/8034 |
| 12 | Avast | 64.9% | 5359/8256 |
| 13 | AVG | 64.9% | 5359/8255 |
| 14 | McAfeeD | 61.2% | 5053/8252 |
| 15 | huorong | 61.1% | 5045/8251 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🪟 Windows | 70 | 69.3% |
| 🐧 Linux | 23 | 22.8% |
| 🤖 Android | 5 | 5.0% |
| 📦 Archiv | 2 | 2.0% |
| ❓ Unbekannt | 1 | 1.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 67 | 66.3% |
| APK-Sideloading | 23 | 22.8% |
| MaaS-Loader | 6 | 5.9% |
| USB / Wechselmedium | 2 | 2.0% |
| Exploit / N-Day | 1 | 1.0% |
| Drive-By / Exploit-Kit | 1 | 1.0% |
| Trojanisierte Software | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🌐 UZ | 58 | 57.4% |
| 2 | 🇫🇷 FR | 17 | 16.8% |
| 3 | 🇩🇪 DE | 15 | 14.9% |
| 4 | 🇺🇸 US | 5 | 5.0% |
| 5 | 🇳🇱 NL | 2 | 2.0% |
| 6 | 🇸🇬 SG | 1 | 1.0% |
| 7 | 🇵🇱 PL | 1 | 1.0% |
| 8 | 🇭🇺 HU | 1 | 1.0% |
| 9 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 8 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Command and Control | 8 |
| Collection | 8 |

<details><summary>d7b92107d726a811ed27… – njrat | 🔴 KRITISCH 89.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>72b817b0b8c93455d5aa… – RemcosRAT | 🔴 KRITISCH 88.2/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>24d75b6886bb29d84bab… – RemcosRAT | 🔴 KRITISCH 88.2/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [97d2b5e10bd366dc1090…](https://bazaar.abuse.ch/sample/97d2b5e10bd366dc10906f09b911384397d5fb41aa00be87614f704a2f34d20a/)

- **Familie:** unbekannt
- **Erkannt von:** 0 von 73 Engines (0.0%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** –
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

### [4d899ed5f1a9f88a009a…](https://bazaar.abuse.ch/sample/4d899ed5f1a9f88a009a9cc4e69c955ca46d7a6aad9c5adcce21bd590af2f799/)

- **Familie:** unbekannt
- **Erkannt von:** 0 von 73 Engines (0.0%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** –
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

### [49ef31c487a297622127…](https://bazaar.abuse.ch/sample/49ef31c487a297622127b83ef0fe910d384d240944559ec8c33c7ea72d11528e/)

- **Familie:** unbekannt
- **Erkannt von:** 0 von 73 Engines (0.0%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** –
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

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

- **exe** (58×)
- **Windows** (35×)
- **RAT** (31×)
- **Android** (23×)
- **x86-64** (21×)
- **Stealer** (20×)
- **elf** (18×)
- **honeypot** (13×)
- **CoinMiner** (13×)
- **Aether** (12×)
- **arm64** (11×)
- **DotNet** (10×)
- **DLL** (10×)
- **dll** (9×)
- **x64** (9×)

## Änderungen – 24h-Vergleich

- ↑ **unbekannt** +16 (46→62)
- ↑ **CoinMiner** +7 (4→11)
- neu: **WARDENStealer** (5)
- neu: **RemcosRAT** (4)
- neu: **RustyStealer** (3)
- neu: **FunStealer** (2)
- neu: **SalatStealer** (2)
- neu: **WannaCry** (1)
- ↓ **Snowlight** -4 (5→1)
- weg: **Mirai** (war 12)
- weg: **Prometei** (war 7)
- weg: **SNOWLIGHT** (war 2)
- weg: **VShell** (war 14)

## Änderungen – 7d-Vergleich

- ↑ **unbekannt** +10 (52→62)
- ↑ **CoinMiner** +9 (2→11)
- neu: **WARDENStealer** (5)
- ↑ **RemcosRAT** +3 (1→4)
- ↑ **njrat** +1 (2→3)
- neu: **RustyStealer** (3)
- neu: **FunStealer** (2)
- ↑ **SalatStealer** +1 (1→2)
- neu: **WannaCry** (1)
- weg: **Prometei** (war 6)
- weg: **Mirai** (war 17)
- weg: **VShell** (war 7)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 4.427 MB |
| σ Dateigröße | 9.103 MB |
| Ø Risiko-Score | 73.3/100 |
| Ø Klassifikations-Konfidenz | 71.8% |
| Samples mit VT | 4/101 |
| Samples mit MITRE | 8/101 |
| Eindeutige Familien | 17 |
| Eindeutige Tags | 82 |
| Unbekannte Familien | 2 (2.0%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 21:38 | [49294c2872cf…](https://bazaar.abuse.ch/sample/49294c2872cfe321eadb0f8c7fac18f14c510463da1cc2477338dcd471ac81e5/) | `exe` | unbekannt | 39.1 | – | – | 🇩🇪DE |
| 21:36 | [4c82a953e7d5…](https://bazaar.abuse.ch/sample/4c82a953e7d5eac5b41ae99799e108f38fb8dcdb2967bf825d002ff77ab6764e/) | `zip` | unbekannt | 32.7 | – | – | 🌐SG |
| 21:36 | [31c463fff834…](https://bazaar.abuse.ch/sample/31c463fff8345fae491284c06560b6e18d7fc1fdc2e4aa928b994fcdc1b0444c/) | `exe` | unbekannt | 39.1 | – | – | 🇩🇪DE |
| 21:35 | [e886d3d8dd64…](https://bazaar.abuse.ch/sample/e886d3d8dd6480f95d0b5c7747bd07078a64638793e5cdeed0c486e8db9678e4/) | `elf` | unbekannt | 43.3 | – | – | 🇩🇪DE |
| 21:35 | [77ec48a5c624…](https://bazaar.abuse.ch/sample/77ec48a5c6249eaa233e610e8abb5761ab780717a2dff2c4c49557fde7cde6c4/) | `sh` | unbekannt | 32.7 | – | – | 🇺🇸US |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 06.12.2026 21:40 UTC*