# MalwareBazaar – 29.12.2026 09:15 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `93ef52eef6e78c673491…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **11** |
| Höchster Score | **89.2/100** – 8c3fa8b1adeeda34… |
| Häufigste Familie | **unbekannt** (74x) |
| Häufigster Typ | **elf** (58x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 5 Samples |
| MITRE gemappt | 4 Samples |
| Ø Dateigröße | 1.55 MB (σ=3.25) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 58 | 57.4%  ███████████ |
| `sh` | 25 | 24.8%  ████ |
| `exe` | 8 | 7.9%  █ |
| `macho` | 3 | 3.0%   |
| `js` | 2 | 2.0%   |
| `zip` | 1 | 1.0%   |
| `bat` | 1 | 1.0%   |
| `dll` | 1 | 1.0%   |
| `ps1` | 1 | 1.0%   |
| `zsh` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 74 | 73.3% |
| 2 | Prometei | 9 | 8.9% |
| 3 | Mirai | 3 | 3.0% |
| 4 | Snowlight | 2 | 2.0% |
| 5 | SNOWLIGHT | 2 | 2.0% |
| 6 | WARDENStealer | 2 | 2.0% |
| 7 | B!ml | 1 | 1.0% |
| 8 | AHF trojan | 1 | 1.0% |
| 9 | RemusStealer | 1 | 1.0% |
| 10 | XWorm | 1 | 1.0% |
| 11 | Foxveil | 1 | 1.0% |
| 12 | AMOS | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Linux-Malware | 54 | 53.5% | 45% |
| Andere / Unbekannt | 27 | 26.7% | 20% |
| Infostealer | 5 | 5.0% | 79% |
| Windows-Malware | 5 | 5.0% | 35% |
| Botnet/IoT | 4 | 4.0% | 88% |
| Skript/Dropper | 2 | 2.0% | 35% |
| RAT | 2 | 2.0% | 95% |
| Trojaner | 1 | 1.0% | 65% |
| Loader | 1 | 1.0% | 75% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 11 | 10.9% |
| 🟠 HOCH | 3 | 3.0% |
| 🟡 MITTEL | 61 | 60.4% |
| 🟢 NIEDRIG | 26 | 25.7% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [8c3fa8b1adeeda…](https://bazaar.abuse.ch/sample/8c3fa8b1adeeda34b1bb5637bdb073c517325b0dba37c04e25656f619dd6fa36/) | AMOS | Infostealer | **89.2** | 🔴 KRITISCH | – | – | ? |
| [e0e62dc85deb5a…](https://bazaar.abuse.ch/sample/e0e62dc85deb5afd4a138a44b80fc29e659539e1f00ee0d10ae3a57b6c40564c/) | XWorm | RAT | **88.4** | 🔴 KRITISCH | – | – | ? |
| [7ef7d547e81b62…](https://bazaar.abuse.ch/sample/7ef7d547e81b623e836d7b10800daafe99e2d4288624e15133a35ddc99a1d918/) | B!ml | Trojaner | **84.5** | 🔴 KRITISCH | 1.4% | ⚠️ KAUM ERKANNT | ✗ |
| [3a2ca13bd719fb…](https://bazaar.abuse.ch/sample/3a2ca13bd719fb6d05e676b612450054ec716fa274928c64e3edea03532a6629/) | Mirai | Botnet/IoT | **84.1** | 🔴 KRITISCH | – | – | ? |
| [47c45ce35cf8ed…](https://bazaar.abuse.ch/sample/47c45ce35cf8ed6dccb9c8bcf0316e8573ffc9fa5c6e3ec970ac3d310a80996d/) | Mirai | Botnet/IoT | **84.0** | 🔴 KRITISCH | – | – | ? |
| [09e69d35bb23e7…](https://bazaar.abuse.ch/sample/09e69d35bb23e7c8a876860dc8f57d9a2cd1a4bd6f5949ce09ef36ec594ff9a4/) | Mirai | Botnet/IoT | **83.8** | 🔴 KRITISCH | – | – | ? |
| [eef729e9df7f18…](https://bazaar.abuse.ch/sample/eef729e9df7f181de27c2809e622698c5f8f1da373de97b157e7df1924fe2bea/) | RemusStealer | Infostealer | **81.1** | 🔴 KRITISCH | – | – | ? |
| [0814d96d32c5e4…](https://bazaar.abuse.ch/sample/0814d96d32c5e49d943e0e48057e5daac0a6b896dfb27951ba1ee74ec5a75196/) | WARDENStealer | Infostealer | **80.7** | 🔴 KRITISCH | – | – | ? |
| [f69ae318818212…](https://bazaar.abuse.ch/sample/f69ae3188182121ea24a7a7a170d47c3007612d8e73297e94b2432255939afde/) | WARDENStealer | Infostealer | **80.6** | 🔴 KRITISCH | – | – | ? |
| [1a5223d2cf2cf7…](https://bazaar.abuse.ch/sample/1a5223d2cf2cf76679fb6fe08c974e945feefefb5d63a4b2be5a68b1507452a3/) | MopsStealer | Infostealer | **80.5** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.0% Erkennungsrate (6906/8525 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.0% | 6906/8525 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.4% | 6598/8525 |
| 6 | Ad-Aware | 75.0% | 3/4 |
| 7 | Kaspersky | 74.8% | 6372/8524 |
| 8 | Google | 71.3% | 6074/8521 |
| 9 | Rising | 68.6% | 5847/8525 |
| 10 | Tamiza | 68.0% | 155/228 |
| 11 | Varist | 66.0% | 5622/8520 |
| 12 | Tencent | 65.0% | 5393/8299 |
| 13 | Avast | 64.7% | 5510/8521 |
| 14 | AVG | 64.7% | 5510/8520 |
| 15 | huorong | 61.2% | 5208/8516 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 85 | 84.2% |
| 🪟 Windows | 10 | 9.9% |
| 🍎 macOS | 3 | 3.0% |
| ❓ Unbekannt | 2 | 2.0% |
| 📦 Archiv | 1 | 1.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 96 | 95.0% |
| Drive-By / Exploit-Kit | 2 | 2.0% |
| Phishing / E-Mail-Anhang | 2 | 2.0% |
| MaaS-Loader | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 77 | 76.2% |
| 2 | 🇺🇸 US | 14 | 13.9% |
| 3 | 🇦🇹 AT | 5 | 5.0% |
| 4 | 🇭🇺 HU | 1 | 1.0% |
| 5 | 🇨🇭 CH | 1 | 1.0% |
| 6 | 🇫🇷 FR | 1 | 1.0% |
| 7 | 🇯🇵 JP | 1 | 1.0% |
| 8 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 4 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 3 |
| Lateral Movement | 3 |
| Command and Control | 1 |
| Collection | 1 |

<details><summary>3a2ca13bd719fb6d05e6… – Mirai | 🔴 KRITISCH 84.1/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>47c45ce35cf8ed6dccb9… – Mirai | 🔴 KRITISCH 84.0/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [7ef7d547e81b623e836d…](https://bazaar.abuse.ch/sample/7ef7d547e81b623e836d7b10800daafe99e2d4288624e15133a35ddc99a1d918/)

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

### [ed222878dd986cf29a15…](https://bazaar.abuse.ch/sample/ed222878dd986cf29a156631ac5083d28d7ab769dd7883ffac1f62064a16c2f6/)

- **Familie:** unbekannt
- **Erkannt von:** 0 von 74 Engines (0.0%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** –
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

### [e1890867336b0765e99d…](https://bazaar.abuse.ch/sample/e1890867336b0765e99d1127e47c5f701d9942c808b2f0a43110a55e6ec91005/)

- **Familie:** unbekannt
- **Erkannt von:** 0 von 74 Engines (0.0%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** –
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

### [d7c8e6e0e9980f74fbe6…](https://bazaar.abuse.ch/sample/d7c8e6e0e9980f74fbe68455237717accd91f0680c4ec8cc66b055d2f62cddc3/)

- **Familie:** AHF trojan
- **Erkannt von:** 4 von 74 Engines (5.4%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** Linux/Mirai_AGen.AHF trojan
- **VT-Reputation:** 0
- **Microsoft Defender:** ✓ **JA** – `Trojan:Script/Wacatac.B!ml`

**Erkennende Engines (4/74):**

| Engine | Erkannter Name |
|--------|----------------|
| ESET-NOD32 | `Linux/Mirai_AGen.AHF trojan` |
| Microsoft 🛡️ | `Trojan:Script/Wacatac.B!ml` |
| Tamiza | `Trojan:Linux/KworkerMasq.T3` |
| huorong | `Trojan/Linux.Mirai.os` |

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

- **elf** (57×)
- **sh** (25×)
- **Prometei** (9×)
- **exe** (7×)
- **Mirai** (3×)
- **macho** (3×)
- **honeypot** (2×)
- **Snowlight** (2×)
- **vshell** (2×)
- **snowlight** (2×)
- **js** (2×)
- **ClickFix** (2×)
- **Foxveil** (2×)
- **macOS** (2×)
- **WARDENStealer** (2×)

## Änderungen – 24h-Vergleich

- ↑ **unbekannt** +44 (30→74)
- ↑ **Prometei** +2 (7→9)
- ↓ **Mirai** -55 (58→3)
- neu: **Snowlight** (2)
- neu: **SNOWLIGHT** (2)
- neu: **WARDENStealer** (2)
- neu: **B!ml** (1)
- neu: **AHF trojan** (1)
- neu: **RemusStealer** (1)
- neu: **XWorm** (1)
- weg: **SilentNet** (war 2)

## Änderungen – 7d-Vergleich

- ↑ **unbekannt** +27 (47→74)
- ↑ **Prometei** +4 (5→9)
- ↓ **Mirai** -34 (37→3)
- neu: **SNOWLIGHT** (2)
- neu: **WARDENStealer** (2)
- neu: **B!ml** (1)
- neu: **AHF trojan** (1)
- neu: **RemusStealer** (1)
- neu: **XWorm** (1)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 1.550 MB |
| σ Dateigröße | 3.254 MB |
| Ø Risiko-Score | 44.7/100 |
| Ø Klassifikations-Konfidenz | 42.5% |
| Samples mit VT | 5/101 |
| Samples mit MITRE | 4/101 |
| Eindeutige Familien | 15 |
| Eindeutige Tags | 38 |
| Unbekannte Familien | 27 (26.7%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 09:10 | [3fbb35d7e3d4…](https://bazaar.abuse.ch/sample/3fbb35d7e3d4cd2f01b66076124a831af6b17561601e02d51c7a6c8f5ac839c7/) | `elf` | Prometei | 43.3 | – | – | 🇩🇪DE |
| 09:04 | [0db92b2ed573…](https://bazaar.abuse.ch/sample/0db92b2ed573d4c861a4d46f0d9dfaad4a895bb8d1a19e0e56de6bf217bf6ec0/) | `elf` | unbekannt | 43.2 | – | – | 🇩🇪DE |
| 09:02 | [80426bf30bfc…](https://bazaar.abuse.ch/sample/80426bf30bfc86b898c0fb7e712ef52b239f9a030a208828bb9836e64e49b72f/) | `elf` | Prometei | 43.2 | – | – | 🇩🇪DE |
| 09:02 | [d005b25677d0…](https://bazaar.abuse.ch/sample/d005b25677d0f13f8be1218677824816fcfefd1b6faeeeca03960f9520cb80c3/) | `elf` | Prometei | 43.2 | – | – | 🇩🇪DE |
| 08:59 | [cb33438ea0f2…](https://bazaar.abuse.ch/sample/cb33438ea0f2985fb9c5f91a5ed45c17d267112d94ac10bd4b36a0f33d0cce3e/) | `elf` | Prometei | 43.1 | – | – | 🇩🇪DE |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 29.12.2026 09:15 UTC*