# MalwareBazaar – 07.12.2026 14:51 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `8c7f234429d2abf24af3…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **20** |
| Höchster Score | **89.1/100** – 2be1791a4ca41187… |
| Häufigste Familie | **unbekannt** (58x) |
| Häufigster Typ | **elf** (62x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 5 Samples |
| MITRE gemappt | 12 Samples |
| Ø Dateigröße | 3.13 MB (σ=3.53) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 62 | 61.4%  ████████████ |
| `hta` | 8 | 7.9%  █ |
| `exe` | 7 | 6.9%  █ |
| `js` | 5 | 5.0%   |
| `zip` | 3 | 3.0%   |
| `apk` | 2 | 2.0%   |
| `docx` | 2 | 2.0%   |
| `macho` | 2 | 2.0%   |
| `jar` | 2 | 2.0%   |
| `sh` | 2 | 2.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 58 | 57.4% |
| 2 | DDoSAgent | 16 | 15.8% |
| 3 | Prometei | 10 | 9.9% |
| 4 | Formbook | 3 | 3.0% |
| 5 | Mirai | 3 | 3.0% |
| 6 | XWorm | 2 | 2.0% |
| 7 | SmvCncPw | 1 | 1.0% |
| 8 | a310Logger | 1 | 1.0% |
| 9 | Agent | 1 | 1.0% |
| 10 | MoonshineLoader | 1 | 1.0% |
| 11 | ELF:Agent-EDA [Trj] | 1 | 1.0% |
| 12 | Malcode!gen | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Linux-Malware | 45 | 44.6% | 45% |
| Botnet/IoT | 12 | 11.9% | 80% |
| Skript/Dropper | 10 | 9.9% | 35% |
| Infostealer | 8 | 7.9% | 82% |
| Trojaner | 5 | 5.0% | 69% |
| Loader | 5 | 5.0% | 75% |
| Windows-Malware | 4 | 4.0% | 35% |
| Andere / Unbekannt | 4 | 4.0% | 20% |
| RAT | 4 | 4.0% | 95% |
| Exploit | 1 | 1.0% | 65% |
| Maldoc | 1 | 1.0% | 35% |
| Android-Malware | 1 | 1.0% | 45% |
| Post-Exploitation | 1 | 1.0% | 75% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 20 | 19.8% |
| 🟠 HOCH | 16 | 15.8% |
| 🟡 MITTEL | 61 | 60.4% |
| 🟢 NIEDRIG | 4 | 4.0% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [2be1791a4ca411…](https://bazaar.abuse.ch/sample/2be1791a4ca4118765322a81d8aead6843562dd997b9b67e37c0e9d1851dcf97/) | Formbook | Infostealer | **89.1** | 🔴 KRITISCH | – | – | ? |
| [3453c5e0ce2fef…](https://bazaar.abuse.ch/sample/3453c5e0ce2fefafb6cee66c8bfba26d85031b8b31d8157a19c4159c9445bfaa/) | Formbook | Infostealer | **88.8** | 🔴 KRITISCH | – | – | ? |
| [1eb1221ee7f994…](https://bazaar.abuse.ch/sample/1eb1221ee7f994a8ae6763e21a677a4f66dc0ba34184089b9ed0b54d8411fc8f/) | Formbook | Infostealer | **88.1** | 🔴 KRITISCH | – | – | ? |
| [7560c0b8301d40…](https://bazaar.abuse.ch/sample/7560c0b8301d40b079956342c01e5e3723bf5b0ea97642fbdd93825830080126/) | XWorm | RAT | **87.9** | 🔴 KRITISCH | – | – | ? |
| [17ac7d26a6bdc5…](https://bazaar.abuse.ch/sample/17ac7d26a6bdc5f95eb33dc2978a9c9e3738a27d0c9e28e19f46c452de24b49c/) | QuasarRAT | RAT | **87.6** | 🔴 KRITISCH | – | – | ? |
| [2252efdea6e39c…](https://bazaar.abuse.ch/sample/2252efdea6e39c63bb6df4be8e9449b7d4c8aa283b162f0a82a68488172f85ed/) | XWorm | RAT | **87.1** | 🔴 KRITISCH | – | – | ? |
| [76c1854f144245…](https://bazaar.abuse.ch/sample/76c1854f1442450a3180f21cf8b5b3ab1278eb1f9ec5ee214fe631cf70ea1bd5/) | unbekannt | Post-Exploitat | **84.7** | 🔴 KRITISCH | – | – | ? |
| [bb9563eee83304…](https://bazaar.abuse.ch/sample/bb9563eee83304743a6cc4ac18a64d192c7e0a4c73b8219ae001889ceaa70d3d/) | unbekannt | Trojaner | **83.6** | 🔴 KRITISCH | – | – | ? |
| [0554f1ce7a2bc9…](https://bazaar.abuse.ch/sample/0554f1ce7a2bc992c9378859f4a1da208fb3075a33756722541676c9b4e11593/) | Mirai | Botnet/IoT | **82.8** | 🔴 KRITISCH | – | – | ? |
| [7690d20bee1fa4…](https://bazaar.abuse.ch/sample/7690d20bee1fa48430e5d4723257082d19885ea80791b173ac025ee536546e20/) | Agent | Trojaner | **82.6** | 🔴 KRITISCH | 4.1% | ⚠️ KAUM ERKANNT | ✗ |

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

**Microsoft Defender (Pflicht-Check):** 81.1% Erkennungsrate (6709/8270 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.1% | 6709/8270 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.5% | 6408/8270 |
| 6 | Kaspersky | 75.3% | 6229/8269 |
| 7 | Ad-Aware | 75.0% | 3/4 |
| 8 | Google | 71.3% | 5891/8266 |
| 9 | Rising | 68.6% | 5676/8270 |
| 10 | Varist | 66.1% | 5465/8265 |
| 11 | Tencent | 65.3% | 5252/8044 |
| 12 | Avast | 64.9% | 5364/8266 |
| 13 | AVG | 64.9% | 5364/8265 |
| 14 | huorong | 61.2% | 5052/8261 |
| 15 | McAfeeD | 61.2% | 5057/8262 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 67 | 66.3% |
| 🪟 Windows | 16 | 15.8% |
| ❓ Unbekannt | 8 | 7.9% |
| 📄 Dokument | 3 | 3.0% |
| 📦 Archiv | 3 | 3.0% |
| 🤖 Android | 2 | 2.0% |
| 🍎 macOS | 2 | 2.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 83 | 82.2% |
| Drive-By / Exploit-Kit | 6 | 5.9% |
| MaaS-Loader | 4 | 4.0% |
| Phishing / E-Mail-Anhang | 3 | 3.0% |
| APK-Sideloading | 2 | 2.0% |
| USB / Wechselmedium | 1 | 1.0% |
| Exploit / N-Day | 1 | 1.0% |
| Trojanisierte Software | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 58 | 57.4% |
| 2 | 🇫🇷 FR | 15 | 14.9% |
| 3 | 🇳🇱 NL | 7 | 6.9% |
| 4 | 🇨🇭 CH | 5 | 5.0% |
| 5 | 🇺🇸 US | 4 | 4.0% |
| 6 | 🇨🇿 CZ | 4 | 4.0% |
| 7 | 🇭🇺 HU | 3 | 3.0% |
| 8 | 🇧🇷 BR | 1 | 1.0% |
| 9 | 🇷🇴 RO | 1 | 1.0% |
| 10 | 🇯🇵 JP | 1 | 1.0% |
| 11 | 🇸🇬 SG | 1 | 1.0% |
| 12 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 12 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 6 |
| Lateral Movement | 6 |
| Collection | 4 |
| Credential Access | 3 |
| Command and Control | 2 |
| Exfiltration | 1 |
| Impact | 1 |

<details><summary>2be1791a4ca411876532… – Formbook | 🔴 KRITISCH 89.1/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Credential Access | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |
| Collection | [T1005](https://attack.mitre.org/techniques/T1005/) | Data from Local System |

</details>
<details><summary>3453c5e0ce2fefafb6ce… – Formbook | 🔴 KRITISCH 88.8/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Credential Access | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |
| Collection | [T1005](https://attack.mitre.org/techniques/T1005/) | Data from Local System |

</details>
<details><summary>1eb1221ee7f994a8ae67… – Formbook | 🔴 KRITISCH 88.1/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Credential Access | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |
| Collection | [T1005](https://attack.mitre.org/techniques/T1005/) | Data from Local System |

</details>
<details><summary>17ac7d26a6bdc5f95eb3… – QuasarRAT | 🔴 KRITISCH 87.6/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1219](https://attack.mitre.org/techniques/T1219/) | Remote Access Software |
| Exfiltration | [T1041](https://attack.mitre.org/techniques/T1041/) | Exfiltration Over C2 Channel |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [b5566531d562d6e015a3…](https://bazaar.abuse.ch/sample/b5566531d562d6e015a3e6324deed681b295afe5a12a706ed143d0453e7c1b97/)

- **Familie:** SmvCncPw
- **Erkannt von:** 32 von 73 Engines (43.8%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** GT:VB.SmvCncPw.1.12B8CD29
- **VT-Reputation:** 0
- **Microsoft Defender:** ✓ **JA** – `GT:VB.SmvCncPw.1.12B8CD29`

**Erkennende Engines (32/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Exploit.RTF-ObfsObjDat.Gen` |
| AVG | `RTF:Obfuscated-gen [Trj]` |
| Antiy-AVL | `Trojan[Exploit]/RTF.CVE-2017-11882` |
| Arcabit | `GT:VB.SmvCncPw.1.12B8CD29 [many]` |
| Avast | `RTF:Obfuscated-gen [Trj]` |
| Avast-Mobile | `FileRepMalware [Trj]` |
| BitDefender 🛡️ | `GT:VB.SmvCncPw.1.12B8CD29` |
| CTX | `docx.exploit-kit.obfsobjdat` |
| DrWeb | `Exploit.Rtf.Obfuscated.32` |
| ESET-NOD32 | `probably Win32/Exploit.CVE-2017-11882.A trojan` |
| Emsisoft | `GT:VB.SmvCncPw.1.12B8CD29 (B)` |
| Fortinet | `MSOffice/RTFDropper.A!tr` |
| GData | `Exploit.RTF-ObfsObjDat.Gen` |
| Google | `Detected` |
| Ikarus | `Exploit.RTF.Doc` |
| Kaspersky | `HEUR:Trojan.Script.Generic` |
| Lionic | `Trojan.MSWord.SmvCncPw.4!c` |
| MaxSecure | `Trojan.Malware.730640816.susgen.npe` |
| McAfeeD | `Trojan:Office/downloader.NE` |
| MicroWorld-eScan | `GT:VB.SmvCncPw.1.12B8CD29` |
| NANO-Antivirus | `Exploit.Rtf.Heuristic-rtf.dinbqn` |
| Rising | `Trojan.Obfus/RTF!1.128E2 (CLASSIC)` |
| Sangfor | `Exploit.Generic-Script.Save.82a8286f` |
| SentinelOne | `Static AI - Malicious OPENXML` |
| Symantec | `Trojan.Gen.NPE` |
| Tencent | `Script.Trojan.Generic.Dplw` |
| TrellixENS | `RTFObfustream.c!000B90245644` |
| TrendMicro | `HEUR_RTFMALFORM` |
| TrendMicro-HouseCall | `HEUR_RTFMALFORM` |
| VIPRE | `GT:VB.SmvCncPw.1.12B8CD29` |
| Varist | `VBS/Agent.CGV1!Eldorado` |
| alibabacloud | `Exploit:MSOffice/Abnormal.U` |

### [7690d20bee1fa48430e5…](https://bazaar.abuse.ch/sample/7690d20bee1fa48430e5d4723257082d19885ea80791b173ac025ee536546e20/)

- **Familie:** Agent
- **Erkannt von:** 3 von 73 Engines (4.1%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** Linux/DDoS.Agent.JR trojan
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (3/73):**

| Engine | Erkannter Name |
|--------|----------------|
| DrWeb | `Linux.BackDoor.Vision.161` |
| ESET-NOD32 | `Linux/DDoS.Agent.JR trojan` |
| Microsoft 🛡️ | `Trojan:Script/Wacatac.B!ml` |

### [b5dfbd0f2f0591a10feb…](https://bazaar.abuse.ch/sample/b5dfbd0f2f0591a10feb274f9045106c32fa3f404ac6c9c8db77be6c839137cd/)

- **Familie:** ELF:Agent-EDA [Trj]
- **Erkannt von:** 9 von 73 Engines (12.3%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:Agent-EDA [Trj]
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (9/73):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:Agent-EDA [Trj]` |
| Avast | `ELF:Agent-EDA [Trj]` |
| Avira | `TR/LINUX.Agent.EDA` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.BackDoor.Vision.161` |
| ESET-NOD32 | `Linux/DDoS.Agent.JR trojan` |
| F-Secure | `Trojan.TR/LINUX.Agent.EDA` |
| Microsoft 🛡️ | `Trojan:Script/Wacatac.B!ml` |
| huorong | `Trojan/Linux.Mirai.kx` |

### [cb01b8434353970f47f5…](https://bazaar.abuse.ch/sample/cb01b8434353970f47f51c448f2712a742dcac2ce9df17a3c371e73c19509cde/)

- **Familie:** Malcode!gen
- **Erkannt von:** 5 von 73 Engines (6.9%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** Scr.Malcode!gen
- **VT-Reputation:** 0
- **Microsoft Defender:** ✓ **JA** – `Phish:HTML/Redirector.PIA!MTB`

**Erkennende Engines (5/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ESET-NOD32 | `JS/TrojanDownloader.Agent.AFCN trojan` |
| Kingsoft | `Script.Troj.hta.2060232` |
| Microsoft 🛡️ | `Phish:HTML/Redirector.PIA!MTB` |
| Symantec | `Scr.Malcode!gen` |
| huorong | `Trojan/JS.Obfuscated.il!crit` |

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

- **elf** (62×)
- **upx-dec** (17×)
- **upx** (17×)
- **Prometei** (10×)
- **DDoSAgent** (9×)
- **hta** (8×)
- **exe** (7×)
- **honeypot** (6×)
- **js** (5×)
- **ClickFix** (4×)
- **stealer** (4×)
- **signed** (3×)
- **zip** (3×)
- **Formbook** (3×)
- **Mirai** (3×)

## Änderungen – 24h-Vergleich

- ↑ **unbekannt** +2 (56→58)
- neu: **DDoSAgent** (16)
- neu: **Prometei** (10)
- neu: **Formbook** (3)
- ↓ **Mirai** -3 (6→3)
- neu: **XWorm** (2)
- neu: **SmvCncPw** (1)
- neu: **a310Logger** (1)
- neu: **Agent** (1)
- neu: **MoonshineLoader** (1)
- weg: **CoinMiner** (war 8)
- weg: **WARDENStealer** (war 2)
- weg: **RemcosRAT** (war 2)
- weg: **RustyStealer** (war 2)
- weg: **SalatStealer** (war 2)
- weg: **Snowlight** (war 10)
- weg: **VShell** (war 2)
- weg: **ConnectWise** (war 2)

## Änderungen – 7d-Vergleich

- ↑ **unbekannt** +4 (54→58)
- neu: **DDoSAgent** (16)
- ↑ **Prometei** +6 (4→10)
- neu: **Formbook** (3)
- ↓ **Mirai** -14 (17→3)
- neu: **XWorm** (2)
- neu: **SmvCncPw** (1)
- neu: **a310Logger** (1)
- neu: **Agent** (1)
- neu: **MoonshineLoader** (1)
- weg: **CoinMiner** (war 3)
- weg: **VShell** (war 7)
- weg: **SalatStealer** (war 2)
- weg: **Snowlight** (war 3)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 3.129 MB |
| σ Dateigröße | 3.526 MB |
| Ø Risiko-Score | 54.0/100 |
| Ø Klassifikations-Konfidenz | 54.8% |
| Samples mit VT | 5/101 |
| Samples mit MITRE | 12/101 |
| Eindeutige Familien | 15 |
| Eindeutige Tags | 58 |
| Unbekannte Familien | 4 (4.0%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 14:48 | [bb9563eee833…](https://bazaar.abuse.ch/sample/bb9563eee83304743a6cc4ac18a64d192c7e0a4c73b8219ae001889ceaa70d3d/) | `apk` | unbekannt | 83.6 | – | – | 🇧🇷BR |
| 14:36 | [0fe029e8513f…](https://bazaar.abuse.ch/sample/0fe029e8513f810e561d3da18902b1ed6c562aae429446879ddc55326ee6fed6/) | `elf` | Prometei | 43.1 | – | – | 🇩🇪DE |
| 14:35 | [a022e133596f…](https://bazaar.abuse.ch/sample/a022e133596f0870a789040f662686eb804af93b11809ae4c5f3d2dcd2e779d9/) | `js` | unbekannt | 38.9 | – | – | 🇩🇪DE |
| 14:35 | [b5566531d562…](https://bazaar.abuse.ch/sample/b5566531d562d6e015a3e6324deed681b295afe5a12a706ed143d0453e7c1b97/) | `docx` | SmvCncPw | 70.6 | 43.8% | 🟠 MÄSSIG ERKANNT | 🇩🇪DE |
| 14:20 | [b8a13b26e3af…](https://bazaar.abuse.ch/sample/b8a13b26e3afebd28a499d5b95e710e1ab423e23f355c4f3ede36b63e49885aa/) | `elf` | unbekannt | 74.6 | – | – | 🌐CH |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 07.12.2026 14:51 UTC*