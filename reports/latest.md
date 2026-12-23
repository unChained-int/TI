# MalwareBazaar – 23.12.2026 17:05 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `93ef52eef6e78c673491…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **100** |
| Kritisch (≥75) | **66** |
| Höchster Score | **89.3/100** – f0787e3e2ee5319a… |
| Häufigste Familie | **Mirai** (57x) |
| Häufigster Typ | **elf** (73x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 3 Samples |
| MITRE gemappt | 64 Samples |
| Ø Dateigröße | 1.83 MB (σ=4.89) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 73 | 73.0%  ██████████████ |
| `exe` | 13 | 13.0%  ██ |
| `apk` | 7 | 7.0%  █ |
| `sh` | 3 | 3.0%   |
| `js` | 2 | 2.0%   |
| `xls` | 1 | 1.0%   |
| `py` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | Mirai | 57 | 57.0% |
| 2 | unbekannt | 24 | 24.0% |
| 3 | Prometei | 6 | 6.0% |
| 4 | njrat | 3 | 3.0% |
| 5 | CoinMiner | 1 | 1.0% |
| 6 | VShell | 1 | 1.0% |
| 7 | FormBook | 1 | 1.0% |
| 8 | Formbook | 1 | 1.0% |
| 9 | RemcosRAT | 1 | 1.0% |
| 10 | ConnectWise | 1 | 1.0% |
| 11 | Ngioweb | 1 | 1.0% |
| 12 | AHF trojan | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Botnet/IoT | 59 | 59.0% | 94% |
| Linux-Malware | 15 | 15.0% | 45% |
| Android-Malware | 7 | 7.0% | 45% |
| Windows-Malware | 6 | 6.0% | 35% |
| RAT | 4 | 4.0% | 95% |
| Infostealer | 3 | 3.0% | 88% |
| Cryptominer | 2 | 2.0% | 75% |
| Andere / Unbekannt | 2 | 2.0% | 20% |
| Backdoor | 1 | 1.0% | 75% |
| Maldoc | 1 | 1.0% | 35% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 66 | 66.0% |
| 🟠 HOCH | 3 | 3.0% |
| 🟡 MITTEL | 29 | 29.0% |
| 🟢 NIEDRIG | 2 | 2.0% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [f0787e3e2ee531…](https://bazaar.abuse.ch/sample/f0787e3e2ee5319af87eeb0a3d14768016c83686cda073359de0a242825b2b49/) | njrat | RAT | **89.3** | 🔴 KRITISCH | – | – | ? |
| [82ab3b73de30f0…](https://bazaar.abuse.ch/sample/82ab3b73de30f0dd36fbcd459c28b215457684ddeac5f808f7d65b58e1d435e9/) | njrat | RAT | **89.2** | 🔴 KRITISCH | – | – | ? |
| [dd84df73d429e2…](https://bazaar.abuse.ch/sample/dd84df73d429e2acb2b566acddf3371edd5b76412706d116221fbf056cf881da/) | FormBook | Infostealer | **88.7** | 🔴 KRITISCH | – | – | ? |
| [16a9e8aa84afac…](https://bazaar.abuse.ch/sample/16a9e8aa84afacc0c777e9ebae026f2d84cf32cd8414925aef9e8c212ee77529/) | Formbook | Infostealer | **88.7** | 🔴 KRITISCH | – | – | ? |
| [29b6b17ffc3015…](https://bazaar.abuse.ch/sample/29b6b17ffc301567381e55ac52af287c6ff245428682803b7d6b1dec137acda8/) | RemcosRAT | RAT | **87.7** | 🔴 KRITISCH | – | – | ? |
| [7d801f47e8b679…](https://bazaar.abuse.ch/sample/7d801f47e8b679870227e2e5ad22dd624681963415e3bd70ff7bc9cd4a4eb5cc/) | Mirai | Botnet/IoT | **84.5** | 🔴 KRITISCH | – | – | ? |
| [f8838c2189a055…](https://bazaar.abuse.ch/sample/f8838c2189a055d8c5bee909d1eb4e6b0715be494c5471cf2f235937c8532b46/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [91f5c1856924c9…](https://bazaar.abuse.ch/sample/91f5c1856924c9d88593e11da277f86f9142f1c5f9c2bcaa02af2d7fd4f762b3/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [9fc0ba07c303ea…](https://bazaar.abuse.ch/sample/9fc0ba07c303eab3c011d76f3c7a369a142ddb1dc7e943f6d4b8d890f1fc9bdf/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [0a64a7daf0a7ba…](https://bazaar.abuse.ch/sample/0a64a7daf0a7ba0e15f8533e6940c374d9893ce14438e0134cfa9d0a48e5339d/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.0% Erkennungsrate (6836/8437 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.0% | 6836/8437 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.5% | 6538/8437 |
| 6 | Ad-Aware | 75.0% | 3/4 |
| 7 | Kaspersky | 74.9% | 6317/8436 |
| 8 | Google | 71.3% | 6012/8433 |
| 9 | Rising | 68.7% | 5793/8437 |
| 10 | Varist | 66.1% | 5570/8432 |
| 11 | Tencent | 65.0% | 5341/8211 |
| 12 | Avast | 64.7% | 5453/8433 |
| 13 | AVG | 64.7% | 5453/8432 |
| 14 | Tamiza | 62.9% | 90/143 |
| 15 | huorong | 61.1% | 5152/8428 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 77 | 77.0% |
| 🪟 Windows | 12 | 12.0% |
| 🤖 Android | 7 | 7.0% |
| ❓ Unbekannt | 3 | 3.0% |
| 📄 Dokument | 1 | 1.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 89 | 89.0% |
| APK-Sideloading | 7 | 7.0% |
| Drive-By / Exploit-Kit | 2 | 2.0% |
| Trojanisierte Software | 1 | 1.0% |
| Phishing / E-Mail-Anhang | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 80 | 80.0% |
| 2 | 🇺🇸 US | 10 | 10.0% |
| 3 | 🇳🇱 NL | 8 | 8.0% |
| 4 | 🇫🇷 FR | 1 | 1.0% |
| 5 | 🇮🇳 IN | 1 | 1.0% |

## MITRE ATT&CK

> 64 von 100 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 57 |
| Lateral Movement | 57 |
| Collection | 6 |
| Command and Control | 4 |
| Credential Access | 2 |
| Impact | 1 |

<details><summary>f0787e3e2ee5319af87e… – njrat | 🔴 KRITISCH 89.3/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>82ab3b73de30f0dd36fb… – njrat | 🔴 KRITISCH 89.2/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>dd84df73d429e2acb2b5… – FormBook | 🔴 KRITISCH 88.7/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Credential Access | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |
| Collection | [T1005](https://attack.mitre.org/techniques/T1005/) | Data from Local System |

</details>
<details><summary>16a9e8aa84afacc0c777… – Formbook | 🔴 KRITISCH 88.7/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Credential Access | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |
| Collection | [T1005](https://attack.mitre.org/techniques/T1005/) | Data from Local System |

</details>
<details><summary>29b6b17ffc301567381e… – RemcosRAT | 🔴 KRITISCH 87.7/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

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

### [154ca70cfb3e6a3dbd79…](https://bazaar.abuse.ch/sample/154ca70cfb3e6a3dbd79f27b00d1d3d40b00eebaf08b478efacd3f5f52962366/)

- **Familie:** Mirai
- **Erkannt von:** 18 von 74 Engines (24.3%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:Mirai-VT [Trj]
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (18/74):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:Mirai-VT [Trj]` |
| Antiy-AVL | `Trojan[Backdoor]/Linux.Gafgyt` |
| Avast | `ELF:Mirai-VT [Trj]` |
| Avast-Mobile | `FileRepMalware [Trj]` |
| Avira | `TR/LINUX.Mirai.VT` |
| Cynet | `Malicious (score: 99)` |
| F-Secure | `Trojan.TR/LINUX.Mirai.VT` |
| Google | `Detected` |
| Ikarus | `Trojan.Linux.Mirai` |
| Lionic | `Trojan.ELF.Mirai.4!c` |
| McAfeeD | `Trojan:Linux/Mirai.ERC` |
| Microsoft 🛡️ | `Backdoor:Linux/Gafgyt.P!MTB` |
| Rising | `Backdoor.Mirai/Linux!1.1402C (CLASSIC)` |
| Sangfor | `Suspicious.Linux.Save.a` |
| Sophos | `Mal/Generic-S` |
| Tamiza | `Backdoor:Linux/Gafgyt.B` |
| Tencent | `Linux.Trojan.Linux.Ljgl` |
| huorong | `Trojan/Linux.Mirai.co` |

### [f77d81d7ceb3a668b624…](https://bazaar.abuse.ch/sample/f77d81d7ceb3a668b624ae3fc0e3eaa6884d022cfe5d4715ab44b65084be871f/)

- **Familie:** AHF trojan
- **Erkannt von:** 4 von 74 Engines (5.4%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** Linux/Mirai_AGen.AHF trojan
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (4/74):**

| Engine | Erkannter Name |
|--------|----------------|
| ESET-NOD32 | `Linux/Mirai_AGen.AHF trojan` |
| Kaspersky | `HEUR:Trojan.Linux.Agent.gen` |
| Tamiza | `Trojan:Linux/KworkerMasq.T3` |
| huorong | `Trojan/Linux.Mirai.i` |


## Top Tags

- **elf** (73×)
- **Mirai** (49×)
- **Torii** (42×)
- **exe** (13×)
- **mirai** (8×)
- **apk** (7×)
- **TAJAPPS** (6×)
- **Prometei** (6×)
- **signed** (4×)
- **sh** (3×)
- **njrat** (3×)
- **RAT** (3×)
- **upx-dec** (2×)
- **upx** (2×)
- **CoinMiner** (2×)

## Änderungen – 24h-Vergleich

- ↑ **Mirai** +10 (47→57)
- ↓ **unbekannt** -13 (37→24)
- ↓ **Prometei** -2 (8→6)
- neu: **njrat** (3)
- neu: **VShell** (1)
- neu: **FormBook** (1)
- neu: **Formbook** (1)
- neu: **RemcosRAT** (1)
- neu: **ConnectWise** (1)

## Änderungen – 7d-Vergleich

- ↑ **Mirai** +31 (26→57)
- ↓ **unbekannt** -23 (47→24)
- ↑ **Prometei** +1 (5→6)
- ↑ **njrat** +2 (1→3)
- neu: **VShell** (1)
- neu: **FormBook** (1)
- neu: **Formbook** (1)
- neu: **RemcosRAT** (1)
- weg: **VisionBot** (war 8)
- weg: **FunStealer** (war 3)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 1.826 MB |
| σ Dateigröße | 4.887 MB |
| Ø Risiko-Score | 69.3/100 |
| Ø Klassifikations-Konfidenz | 77.2% |
| Samples mit VT | 3/100 |
| Samples mit MITRE | 64/100 |
| Eindeutige Familien | 14 |
| Eindeutige Tags | 46 |
| Unbekannte Familien | 2 (2.0%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 17:02 | [7d801f47e8b6…](https://bazaar.abuse.ch/sample/7d801f47e8b679870227e2e5ad22dd624681963415e3bd70ff7bc9cd4a4eb5cc/) | `elf` | Mirai | 84.5 | – | – | 🇩🇪DE |
| 16:55 | [f8838c2189a0…](https://bazaar.abuse.ch/sample/f8838c2189a055d8c5bee909d1eb4e6b0715be494c5471cf2f235937c8532b46/) | `sh` | Mirai | 84.4 | – | – | 🇩🇪DE |
| 16:55 | [91f5c1856924…](https://bazaar.abuse.ch/sample/91f5c1856924c9d88593e11da277f86f9142f1c5f9c2bcaa02af2d7fd4f762b3/) | `elf` | Mirai | 84.4 | – | – | 🇩🇪DE |
| 16:55 | [9fc0ba07c303…](https://bazaar.abuse.ch/sample/9fc0ba07c303eab3c011d76f3c7a369a142ddb1dc7e943f6d4b8d890f1fc9bdf/) | `elf` | Mirai | 84.4 | – | – | 🇩🇪DE |
| 16:55 | [0a64a7daf0a7…](https://bazaar.abuse.ch/sample/0a64a7daf0a7ba0e15f8533e6940c374d9893ce14438e0134cfa9d0a48e5339d/) | `elf` | Mirai | 84.4 | – | – | 🇩🇪DE |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 23.12.2026 17:05 UTC*