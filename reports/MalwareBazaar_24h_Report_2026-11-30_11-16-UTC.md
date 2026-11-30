# MalwareBazaar – 30.11.2026 11:16 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `c7937a0589cfc76c51ef…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **34** |
| Höchster Score | **97.0/100** – 937df76cfba6b873… |
| Häufigste Familie | **unbekannt** (47x) |
| Häufigster Typ | **elf** (32x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 5 Samples |
| MITRE gemappt | 27 Samples |
| Ø Dateigröße | 4.15 MB (σ=7.65) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 32 | 31.7%  ██████ |
| `js` | 29 | 28.7%  █████ |
| `exe` | 14 | 13.9%  ██ |
| `vbs` | 7 | 6.9%  █ |
| `sh` | 4 | 4.0%   |
| `macho` | 4 | 4.0%   |
| `apk` | 3 | 3.0%   |
| `xlsx` | 2 | 2.0%   |
| `jar` | 2 | 2.0%   |
| `rar` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 47 | 46.5% |
| 2 | Mirai | 14 | 13.9% |
| 3 | Prometei | 10 | 9.9% |
| 4 | RemcosRAT | 6 | 5.9% |
| 5 | AgentTesla | 6 | 5.9% |
| 6 | Formbook | 4 | 4.0% |
| 7 | WannaCry | 1 | 1.0% |
| 8 | FormBook | 1 | 1.0% |
| 9 | MassLogger | 1 | 1.0% |
| 10 | PureRAT | 1 | 1.0% |
| 11 | Trojan.Generic.40777823 | 1 | 1.0% |
| 12 | GuLoader | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Skript/Dropper | 25 | 24.8% | 35% |
| Linux-Malware | 16 | 15.8% | 45% |
| Botnet/IoT | 14 | 13.9% | 95% |
| RAT | 10 | 9.9% | 91% |
| Andere / Unbekannt | 10 | 9.9% | 20% |
| Infostealer | 9 | 8.9% | 86% |
| Windows-Malware | 6 | 5.9% | 35% |
| Android-Malware | 3 | 3.0% | 45% |
| Maldoc | 2 | 2.0% | 35% |
| Loader | 2 | 2.0% | 85% |
| Trojaner | 2 | 2.0% | 65% |
| Ransomware | 1 | 1.0% | 95% |
| Cryptominer | 1 | 1.0% | 75% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 34 | 33.7% |
| 🟠 HOCH | 5 | 5.0% |
| 🟡 MITTEL | 52 | 51.5% |
| 🟢 NIEDRIG | 10 | 9.9% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [937df76cfba6b8…](https://bazaar.abuse.ch/sample/937df76cfba6b873a24eb3eddf380713f228d3ecce34f0426289e80569c2fd66/) | WannaCry | Ransomware | **97.0** | 🔴 KRITISCH | – | – | ? |
| [bd62689771d130…](https://bazaar.abuse.ch/sample/bd62689771d1303d665e3fe9baa27afb40c77453f611a7519c72b14e538fb0f0/) | RemcosRAT | RAT | **89.1** | 🔴 KRITISCH | – | – | ? |
| [05288fef718cde…](https://bazaar.abuse.ch/sample/05288fef718cdee811cb02d751a57a4ebc41a3643d00a7d9bef95dabcc4099c7/) | FormBook | Infostealer | **89.1** | 🔴 KRITISCH | – | – | ? |
| [07e1b135c49c4a…](https://bazaar.abuse.ch/sample/07e1b135c49c4af3a920a540285da854dc024e3ebe13a0e050eb6d69cdadf0ab/) | Formbook | Infostealer | **89.1** | 🔴 KRITISCH | – | – | ? |
| [16a477cf91bd2f…](https://bazaar.abuse.ch/sample/16a477cf91bd2f987ac286d8d2a82bfcae89e1cffd4ac36fad6d89c03afa4f44/) | Formbook | Infostealer | **89.1** | 🔴 KRITISCH | – | – | ? |
| [2aa33f09a35404…](https://bazaar.abuse.ch/sample/2aa33f09a3540496a85341f1467accf9d43aef4918596716e04bbf2fbd799b6f/) | Formbook | Infostealer | **89.1** | 🔴 KRITISCH | – | – | ? |
| [0823ac8f128725…](https://bazaar.abuse.ch/sample/0823ac8f1287254af1a9843ffbb8fad398b69ecd848fcb586b459463bce11052/) | Formbook | Infostealer | **88.8** | 🔴 KRITISCH | – | – | ? |
| [0da0e02c9010e9…](https://bazaar.abuse.ch/sample/0da0e02c9010e98eba7479763abebbee6fe04d2ef85937006b32749988a2bfe5/) | RemcosRAT | RAT | **88.1** | 🔴 KRITISCH | – | – | ? |
| [cae2c4e03bd172…](https://bazaar.abuse.ch/sample/cae2c4e03bd172823dc3ef037bd1aa7e8c5dc9101a3783ae6bcd02c1db25d4d1/) | RemcosRAT | RAT | **88.1** | 🔴 KRITISCH | – | – | ? |
| [f7949bbb3cfc02…](https://bazaar.abuse.ch/sample/f7949bbb3cfc02171c17eacb0b6d07a125567037a36adce4f175796670a9d7f4/) | RemcosRAT | RAT | **86.3** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.2% Erkennungsrate (6662/8203 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.0% | 23/25 |
| 2 | Microsoft 🛡️ | 81.2% | 6662/8203 |
| 3 | McAfee-GW-Edition | 80.0% | 4/5 |
| 4 | MAX | 80.0% | 8/10 |
| 5 | ESET-NOD32 | 77.5% | 6359/8203 |
| 6 | Kaspersky | 75.4% | 6185/8202 |
| 7 | Ad-Aware | 75.0% | 3/4 |
| 8 | Google | 71.3% | 5846/8199 |
| 9 | Rising | 68.7% | 5635/8203 |
| 10 | Varist | 66.2% | 5424/8198 |
| 11 | Tencent | 65.3% | 5212/7977 |
| 12 | Avast | 65.1% | 5335/8199 |
| 13 | AVG | 65.1% | 5335/8198 |
| 14 | McAfeeD | 61.3% | 5020/8195 |
| 15 | huorong | 61.1% | 5006/8195 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 37 | 36.6% |
| ❓ Unbekannt | 31 | 30.7% |
| 🪟 Windows | 22 | 21.8% |
| 🍎 macOS | 4 | 4.0% |
| 🤖 Android | 3 | 3.0% |
| 📄 Dokument | 2 | 2.0% |
| 📦 Archiv | 2 | 2.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 62 | 61.4% |
| Drive-By / Exploit-Kit | 30 | 29.7% |
| APK-Sideloading | 3 | 3.0% |
| Phishing / E-Mail-Anhang | 2 | 2.0% |
| Trojanisierte Software | 2 | 2.0% |
| Exploit / N-Day | 1 | 1.0% |
| MaaS-Loader | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇦🇹 AT | 34 | 33.7% |
| 2 | 🇩🇪 DE | 25 | 24.8% |
| 3 | 🇺🇸 US | 10 | 9.9% |
| 4 | 🇨🇭 CH | 5 | 5.0% |
| 5 | 🇳🇱 NL | 5 | 5.0% |
| 6 | 🇫🇷 FR | 4 | 4.0% |
| 7 | 🇸🇬 SG | 4 | 4.0% |
| 8 | 🇯🇵 JP | 3 | 3.0% |
| 9 | 🌐 TH | 2 | 2.0% |
| 10 | 🌐 PT | 2 | 2.0% |
| 11 | 🌐 EG | 2 | 2.0% |
| 12 | 🇪🇸 ES | 2 | 2.0% |
| 13 | 🇭🇺 HU | 1 | 1.0% |
| 14 | 🇷🇺 RU | 1 | 1.0% |
| 15 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 27 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 14 |
| Lateral Movement | 14 |
| Collection | 11 |
| Command and Control | 7 |
| Credential Access | 5 |
| Execution | 2 |
| Defense Evasion | 1 |

<details><summary>bd62689771d1303d665e… – RemcosRAT | 🔴 KRITISCH 89.1/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>05288fef718cdee811cb… – FormBook | 🔴 KRITISCH 89.1/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Credential Access | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |
| Collection | [T1005](https://attack.mitre.org/techniques/T1005/) | Data from Local System |

</details>
<details><summary>07e1b135c49c4af3a920… – Formbook | 🔴 KRITISCH 89.1/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Credential Access | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |
| Collection | [T1005](https://attack.mitre.org/techniques/T1005/) | Data from Local System |

</details>
<details><summary>16a477cf91bd2f987ac2… – Formbook | 🔴 KRITISCH 89.1/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Credential Access | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |
| Collection | [T1005](https://attack.mitre.org/techniques/T1005/) | Data from Local System |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [2937a4eaa81dbe77e033…](https://bazaar.abuse.ch/sample/2937a4eaa81dbe77e0334b806e06bf65dde68eaea23849bb5da6370c67994266/)

- **Familie:** Trojan.Generic.40777823
- **Erkannt von:** 28 von 72 Engines (38.9%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Trojan.Generic.40777823
- **VT-Reputation:** -1
- **Microsoft Defender:** ✓ **JA** – `Trojan.Generic.40777823`

**Erkennende Engines (28/72):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Trojan.Linux.Agent` |
| AhnLab-V3 | `Backdoor/Linux.cwpsrv` |
| Arcabit | `Trojan.Generic.D26E385F` |
| BitDefender 🛡️ | `Trojan.Generic.40777823` |
| CAT-QuickHeal | `Elf.Backdoor.A29186460` |
| CTX | `elf.trojan.generic` |
| ESET-NOD32 | `Linux/Agent.BSO trojan` |
| Emsisoft | `Trojan.Generic.40777823 (B)` |
| Fortinet | `ELF/OTRC.349F!tr` |
| GData | `Trojan.Generic.40777823` |
| Google | `Detected` |
| Ikarus | `Trojan.Linux.Agent` |
| Kaspersky | `HEUR:Trojan.Linux.Agent.gen` |
| Lionic | `Trojan.Linux.Agent.4!c` |
| MaxSecure | `Trojan.Malware.8328611.susgen.npe` |
| McAfeeD | `ti!2937A4EAA81D` |
| MicroWorld-eScan | `Trojan.Generic.40777823` |
| Microsoft 🛡️ | `Trojan:Linux/Multiverze!rfn` |
| Rising | `Backdoor.Cwpdoor/Linux!1.14AEB (CLASSIC)` |
| Skyhigh | `Linux/Agent.pca` |
| Symantec | `Trojan Horse` |
| Tencent | `Malware.Linux.Generic.1c0ca509` |
| TrendMicro | `Trojan.Linux.MULTIVERZE.USBLKA26` |
| TrendMicro-HouseCall | `Trojan.Linux.MULTIVERZE.USBLKA26` |
| VIPRE | `Trojan.Generic.40777823` |
| Varist | `E64/ABTrojan.XNGJ-` |
| ViRobot | `Backdoor.Linux.S.Agent.820848` |
| alibabacloud | `Trojan:Linux/Wacatac.C9nj` |

### [5a9c99e4a160fe66e044…](https://bazaar.abuse.ch/sample/5a9c99e4a160fe66e04427c36ce0d9233e9aba9fac1919a805f0d7016cf84b18/)

- **Familie:** Stealer
- **Erkannt von:** 29 von 74 Engines (39.2%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Gen:Variant.Stealer.1789
- **VT-Reputation:** 0
- **Microsoft Defender:** ✓ **JA** – `Gen:Variant.Stealer.1789`

**Erkennende Engines (29/74):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Gen:Variant.Stealer.1789` |
| APEX | `Malicious` |
| AVG | `Win64:Evo-gen [Trj]` |
| AhnLab-V3 | `Trojan/Win.Generic.R804845` |
| Arcabit | `Trojan.Stealer.D6FD` |
| Avast | `Win64:Evo-gen [Trj]` |
| Avira | `TR/W64.Evo` |
| BitDefender 🛡️ | `Gen:Variant.Stealer.1789` |
| Bkav | `W32.Malware.EF8069C6` |
| CTX | `exe.spyware.generic` |
| CrowdStrike | `win/malicious_confidence_100% (D)` |
| Cylance | `Unsafe` |
| Cynet | `Malicious (score: 99)` |
| ESET-NOD32 | `Win64/PSW.Agent.BCI trojan` |
| Elastic | `malicious (high confidence)` |
| Emsisoft | `Gen:Variant.Stealer.1789 (B)` |
| F-Secure | `Trojan.TR/W64.Evo` |
| GData | `Gen:Variant.Stealer.1789` |
| Google | `Detected` |
| Kingsoft | `malware.kb.a.875` |
| MicroWorld-eScan | `Gen:Variant.Stealer.1789` |
| Rising | `Backdoor.Generic!8.CE (TFE:2:0pFGmaEaYDN)` |
| SentinelOne | `Static AI - Suspicious PE` |
| Skyhigh | `Generic Malware.cq` |
| Symantec | `ML.Attribute.HighConfidence` |
| Tencent | `Trojan.Win64.Kryptik.16007502` |
| TrellixENS | `Generic Malware.cq` |
| VIPRE | `Gen:Variant.Stealer.1789` |
| Varist | `W64/Agent.NRS.gen!Eldorado` |

### [448e1d3b71e0b6549c8d…](https://bazaar.abuse.ch/sample/448e1d3b71e0b6549c8dd7bf522f10e58b0d98d4e28f46b4b52cd5141dff932b/)

- **Familie:** Mirai
- **Erkannt von:** 1 von 72 Engines (1.4%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** Trojan:Script/Wacatac.B!ml
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (1/72):**

| Engine | Erkannter Name |
|--------|----------------|
| Microsoft 🛡️ | `Trojan:Script/Wacatac.B!ml` |

### [705078aefabbab8f0047…](https://bazaar.abuse.ch/sample/705078aefabbab8f0047a5747a0765523c1b5ee8a29744b741b678b78cea27a3/)

- **Familie:** unbekannt
- **Erkannt von:** 0 von 72 Engines (0.0%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** –
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

### [c7937a0589cfc76c51ef…](https://bazaar.abuse.ch/sample/c7937a0589cfc76c51ef46b2f4e5b5d7e3da42bf01740baebe5e3d45c8cb0b88/) ⭐ **WOCHEN-SAMPLE**

- **Familie:** ConnectWise
- **Erkannt von:** 29 von 74 Engines (39.2%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Unwanted-Program ( 005c6d501 )
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Trojan:Win32/Suschil!rfn`

**Erkennende Engines (29/74):**

| Engine | Erkannter Name |
|--------|----------------|
| Antiy-AVL | `RiskWare[RemoteAdmin]/MSIL.ConnectWise` |
| Bkav | `W32.Malware.CE6D6E6` |
| Cylance | `Unsafe` |
| DeepInstinct | `MALICIOUS` |
| ESET-NOD32 | `Win32/RemoteAdmin.ConnectWiseControl.E potentially unsafe application` |
| Elastic | `malicious (high confidence)` |
| Fortinet | `W32/PossibleThreat` |
| GData | `Win32.Trojan.Agent.TQDT4J` |
| Google | `Detected` |
| Ikarus | `PUA.MSIL.ConnectWise` |
| K7AntiVirus | `Unwanted-Program ( 005c6d501 )` |
| K7GW | `Unwanted-Program ( 005c6d501 )` |
| Kingsoft | `Win32.HACKTOOL.RemoteAdmin.v` |
| Lionic | `Trojan.Win32.ConnectWise.4!c` |
| Malwarebytes | `RiskWare.ConnectWise.Abused` |
| Microsoft 🛡️ | `Trojan:Win32/Suschil!rfn` |
| NANO-Antivirus | `Trojan.Win32.Drop.llafhv` |
| Paloalto | `generic.ml` |
| Panda | `Trj/PhxBzA.A` |
| Rising | `Trojan.Generic!8.C3 (CLOUD)` |
| SentinelOne | `Static AI - Suspicious PE` |
| Symantec | `ML.Attribute.HighConfidence` |
| Tencent | `Trojan.Win32.Agent.16004532` |
| TrendMicro-HouseCall | `TROJ_GEN.R002H06K926` |
| VBA32 | `BScope.Riskware.ConnectWise` |
| Varist | `W32/ConnectWise.B.gen!Eldorado` |
| VirIT | `Trojan.Win32.GenusC.IHR` |
| Zillya | `Tool.Convagent.Win32.869` |
| huorong | `HackTool/ConnectWiseControl.i` |


## Top Tags

- **js** (29×)
- **elf** (28×)
- **Mirai** (14×)
- **exe** (13×)
- **Prometei** (10×)
- **vbs** (8×)
- **RemcosRAT** (6×)
- **AgentTesla** (6×)
- **Torii** (5×)
- **cowrie** (4×)
- **honeypot** (4×)
- **Formbook** (4×)
- **AMOS** (4×)
- **ClickFix** (4×)
- **Foxveil** (4×)

## Änderungen – 24h-Vergleich

- ↑ **unbekannt** +16 (31→47)
- ↓ **Mirai** -16 (30→14)
- ↓ **Prometei** -2 (12→10)
- ↑ **RemcosRAT** +5 (1→6)
- ↑ **AgentTesla** +5 (1→6)
- neu: **Formbook** (4)
- ↓ **WannaCry** -1 (2→1)
- neu: **FormBook** (1)
- neu: **MassLogger** (1)
- neu: **PureRAT** (1)
- weg: **RustyStealer** (war 2)
- weg: **AMOS** (war 2)
- weg: **njrat** (war 2)

## Änderungen – 7d-Vergleich

- ↑ **unbekannt** +11 (36→47)
- ↓ **Mirai** -2 (16→14)
- ↑ **Prometei** +3 (7→10)
- ↑ **RemcosRAT** +5 (1→6)
- ↑ **AgentTesla** +5 (1→6)
- ↑ **Formbook** +3 (1→4)
- neu: **FormBook** (1)
- neu: **MassLogger** (1)
- neu: **PureRAT** (1)
- weg: **EasyShell** (war 4)
- weg: **CatStorm** (war 3)
- weg: **FunStealer** (war 3)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 4.146 MB |
| σ Dateigröße | 7.654 MB |
| Ø Risiko-Score | 54.4/100 |
| Ø Klassifikations-Konfidenz | 56.4% |
| Samples mit VT | 5/101 |
| Samples mit MITRE | 27/101 |
| Eindeutige Familien | 20 |
| Eindeutige Tags | 64 |
| Unbekannte Familien | 10 (9.9%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 10:45 | [15e91ee5d0f7…](https://bazaar.abuse.ch/sample/15e91ee5d0f79908fd0dd5083b438876cdb4dacccfb2168e8955ae230d370749/) | `xlsx` | unbekannt | 38.7 | – | – | 🇫🇷FR |
| 10:28 | [bd62689771d1…](https://bazaar.abuse.ch/sample/bd62689771d1303d665e3fe9baa27afb40c77453f611a7519c72b14e538fb0f0/) | `rar` | RemcosRAT | 89.1 | – | – | 🌐HU |
| 10:15 | [937df76cfba6…](https://bazaar.abuse.ch/sample/937df76cfba6b873a24eb3eddf380713f228d3ecce34f0426289e80569c2fd66/) | `exe` | WannaCry | 97.0 | – | – | 🇺🇸US |
| 10:09 | [a074f5e9b587…](https://bazaar.abuse.ch/sample/a074f5e9b58709497c0f8cf67b1e48a711bcb56c63e54b1365b186bdf15ba1e9/) | `elf` | Mirai | 83.6 | – | – | 🌐SG |
| 09:59 | [fecc068b392c…](https://bazaar.abuse.ch/sample/fecc068b392c5d8c9f0da822252e8f57ed5713174fc5266040899785cebf1fb4/) | `exe` | unbekannt | 38.0 | – | – | 🇫🇷FR |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 30.11.2026 11:16 UTC*