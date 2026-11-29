# MalwareBazaar – 29.11.2026 01:05 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `c7937a0589cfc76c51ef…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **36** |
| Höchster Score | **86.9/100** – 820660ccd241c868… |
| Häufigste Familie | **unbekannt** (41x) |
| Häufigster Typ | **exe** (71x) |
| Hauptplattform | **Windows** |
| VT-angereichert | 5 Samples |
| MITRE gemappt | 26 Samples |
| Ø Dateigröße | 3.64 MB (σ=9.11) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `exe` | 71 | 70.3%  ██████████████ |
| `elf` | 23 | 22.8%  ████ |
| `sh` | 3 | 3.0%   |
| `zip` | 2 | 2.0%   |
| `html` | 1 | 1.0%   |
| `msi` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 41 | 40.6% |
| 2 | Mirai | 11 | 10.9% |
| 3 | SalatStealer | 8 | 7.9% |
| 4 | Prometei | 7 | 6.9% |
| 5 | SilentNet | 7 | 6.9% |
| 6 | QuasarRAT | 6 | 5.9% |
| 7 | AsyncRAT | 4 | 4.0% |
| 8 | njrat | 4 | 4.0% |
| 9 | CoinMiner | 4 | 4.0% |
| 10 | Trojan.GenericKDZ.122276 | 2 | 2.0% |
| 11 | RemusStealer | 2 | 2.0% |
| 12 | MalwareX-gen [Misc] | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Windows-Malware | 39 | 38.6% | 35% |
| RAT | 14 | 13.9% | 95% |
| Linux-Malware | 12 | 11.9% | 45% |
| Botnet/IoT | 11 | 10.9% | 95% |
| Infostealer | 10 | 9.9% | 75% |
| Andere / Unbekannt | 5 | 5.0% | 20% |
| Trojaner | 5 | 5.0% | 65% |
| Cryptominer | 4 | 4.0% | 75% |
| Loader | 1 | 1.0% | 75% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 36 | 35.6% |
| 🟠 HOCH | 9 | 8.9% |
| 🟡 MITTEL | 51 | 50.5% |
| 🟢 NIEDRIG | 5 | 5.0% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [820660ccd241c8…](https://bazaar.abuse.ch/sample/820660ccd241c8685d6ef7b4c6b1a3b84bedff4c8f228a7bc0529a0df3a21a91/) | AsyncRAT | RAT | **86.9** | 🔴 KRITISCH | – | – | ? |
| [97f93390f06a01…](https://bazaar.abuse.ch/sample/97f93390f06a0177e2c99e46d8e86a39c7db2505812dd33b93c19568f7d70e36/) | AsyncRAT | RAT | **86.9** | 🔴 KRITISCH | – | – | ? |
| [ed3dddd5cadf79…](https://bazaar.abuse.ch/sample/ed3dddd5cadf795219ca8d88d07e2addecd3dd29e8b43a8af28bb89f62fd2688/) | AsyncRAT | RAT | **86.9** | 🔴 KRITISCH | – | – | ? |
| [49a231369d3c4c…](https://bazaar.abuse.ch/sample/49a231369d3c4cf446f6608697e73ffe08b4ffd4fadd46a223392c12c4f8be03/) | njrat | RAT | **86.9** | 🔴 KRITISCH | – | – | ? |
| [a104634cbecbfb…](https://bazaar.abuse.ch/sample/a104634cbecbfb5aa3f8dc6003e15939e867d88ebc9fcfebd16a43e4bd44f43d/) | njrat | RAT | **86.8** | 🔴 KRITISCH | – | – | ? |
| [c498ddbe1fb15d…](https://bazaar.abuse.ch/sample/c498ddbe1fb15d4fec2d905a950357a21253ec23b7f613cffcce38a520768c4e/) | njrat | RAT | **86.8** | 🔴 KRITISCH | – | – | ? |
| [085e5bd44ca0fd…](https://bazaar.abuse.ch/sample/085e5bd44ca0fd15f69c1ca1669f45d038b90fdfe0d8167db8ae19d38ae59439/) | njrat | RAT | **86.8** | 🔴 KRITISCH | – | – | ? |
| [454681a641c691…](https://bazaar.abuse.ch/sample/454681a641c6911dfec828fa3befe52aa2a7af390532a94af2446ae1ac679be8/) | AsyncRAT | RAT | **86.8** | 🔴 KRITISCH | – | – | ? |
| [f78255c1d7975c…](https://bazaar.abuse.ch/sample/f78255c1d7975cae36db1416a4ac32358376aae12244da4abddd1eeed5987ba4/) | QuasarRAT | RAT | **86.8** | 🔴 KRITISCH | – | – | ? |
| [d61bc53353fb72…](https://bazaar.abuse.ch/sample/d61bc53353fb722da705f3b533a98631981347e6a477b48b115028d59f794e44/) | QuasarRAT | RAT | **86.8** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.2% Erkennungsrate (6644/8183 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.0% | 23/25 |
| 2 | Microsoft 🛡️ | 81.2% | 6644/8183 |
| 3 | McAfee-GW-Edition | 80.0% | 4/5 |
| 4 | MAX | 80.0% | 8/10 |
| 5 | ESET-NOD32 | 77.5% | 6342/8183 |
| 6 | Kaspersky | 75.5% | 6174/8182 |
| 7 | Ad-Aware | 75.0% | 3/4 |
| 8 | Google | 71.3% | 5831/8179 |
| 9 | Rising | 68.7% | 5619/8183 |
| 10 | Varist | 66.1% | 5409/8178 |
| 11 | Tencent | 65.3% | 5196/7957 |
| 12 | Avast | 65.1% | 5325/8179 |
| 13 | AVG | 65.1% | 5325/8178 |
| 14 | McAfeeD | 61.3% | 5012/8175 |
| 15 | huorong | 61.1% | 4993/8175 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🪟 Windows | 72 | 71.3% |
| 🐧 Linux | 26 | 25.7% |
| 📦 Archiv | 2 | 2.0% |
| ❓ Unbekannt | 1 | 1.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 99 | 98.0% |
| MaaS-Loader | 1 | 1.0% |
| Trojanisierte Software | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 76 | 75.2% |
| 2 | 🇳🇱 NL | 14 | 13.9% |
| 3 | 🇭🇺 HU | 3 | 3.0% |
| 4 | 🇺🇸 US | 2 | 2.0% |
| 5 | 🇫🇷 FR | 2 | 2.0% |
| 6 | 🇧🇷 BR | 2 | 2.0% |
| 7 | 🇸🇬 SG | 1 | 1.0% |
| 8 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 26 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Command and Control | 14 |
| Initial Access | 12 |
| Lateral Movement | 12 |
| Exfiltration | 6 |
| Execution | 4 |
| Collection | 4 |

<details><summary>820660ccd241c8685d6e… – AsyncRAT | 🔴 KRITISCH 86.9/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Execution | [T1059](https://attack.mitre.org/techniques/T1059/) | Command and Scripting Interpreter |

</details>
<details><summary>97f93390f06a0177e2c9… – AsyncRAT | 🔴 KRITISCH 86.9/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Execution | [T1059](https://attack.mitre.org/techniques/T1059/) | Command and Scripting Interpreter |

</details>
<details><summary>ed3dddd5cadf795219ca… – AsyncRAT | 🔴 KRITISCH 86.9/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Execution | [T1059](https://attack.mitre.org/techniques/T1059/) | Command and Scripting Interpreter |

</details>
<details><summary>49a231369d3c4cf446f6… – njrat | 🔴 KRITISCH 86.9/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>a104634cbecbfb5aa3f8… – njrat | 🔴 KRITISCH 86.8/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [83b44e34be741fcc37f0…](https://bazaar.abuse.ch/sample/83b44e34be741fcc37f0f25b612b37d404cffbf71f7316d27654cca7cec6f6fd/)

- **Familie:** MalwareX-gen [Misc]
- **Erkannt von:** 18 von 72 Engines (25.0%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** MalwareX-gen [Misc]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (18/72):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `MalwareX-gen [Misc]` |
| Avast | `MalwareX-gen [Misc]` |
| Bkav | `W32.Malware.CEBEE6C1` |
| CrowdStrike | `win/malicious_confidence_70% (D)` |
| DeepInstinct | `MALICIOUS` |
| ESET-NOD32 | `Win64/PSW.Agent_AGen.JG trojan` |
| Elastic | `malicious (high confidence)` |
| Google | `Detected` |
| Kaspersky | `Trojan-PSW.Win32.Coins.asgs` |
| Kingsoft | `Win32.Trojan-PSW.Coins.asgs` |
| McAfeeD | `ti!83B44E34BE74` |
| Microsoft 🛡️ | `Trojan:Win32/Wacatac.B!ml` |
| Paloalto | `generic.ml` |
| SentinelOne | `Static AI - Suspicious PE` |
| Sophos | `Mal/Generic-S` |
| Tencent | `Trojan-Spy.Python.Disco.16001307` |
| alibabacloud | `Trojan[stealer]:Win/Agent_AGen.JU` |
| huorong | `TrojanSpy/Stealer.jl` |

### [a2cd8dd6066f767dbb59…](https://bazaar.abuse.ch/sample/a2cd8dd6066f767dbb59ffee3d9759ceb5606b4384e77884dd3f741a7392e338/)

- **Familie:** Trojan.GenericKD.82306658
- **Erkannt von:** 48 von 72 Engines (66.7%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Trojan.GenericKD.82306658
- **VT-Reputation:** 0
- **Microsoft Defender:** ✓ **JA** – `Trojan.GenericKD.82306658`

**Erkennende Engines (48/72):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Trojan.GenericKD.82306658` |
| APEX | `Malicious` |
| AVG | `Win64:MalwareX-gen [Hack]` |
| AhnLab-V3 | `Trojan/Win.Generic.R810206` |
| Antiy-AVL | `Trojan/Win32.Agent` |
| Arcabit | `Trojan.Generic.D4E7E662` |
| Avast | `Win64:MalwareX-gen [Hack]` |
| Avira | `TR/W64.MalwareX` |
| BitDefender 🛡️ | `Trojan.GenericKD.82306658` |
| Bkav | `W32.Malware.EBE4C5B4` |
| CTX | `exe.trojan.generic` |
| CrowdStrike | `win/malicious_confidence_100% (W)` |
| Cylance | `Unsafe` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `BackDoor.XWorm.464` |
| ESET-NOD32 | `Win64/Agent_AGen.RPA trojan` |
| Elastic | `malicious (high confidence)` |
| Emsisoft | `Trojan.GenericKD.82306658 (B)` |
| F-Secure | `Trojan.TR/W64.MalwareX` |
| Fortinet | `W64/Agent_AGen.RPA!tr` |
| GData | `Trojan.GenericKD.82306658` |
| Google | `Detected` |
| Gridinsoft | `Trojan.Win64.Agent.oa!s1` |
| Ikarus | `Trojan.Win64.Agent` |
| K7AntiVirus | `Trojan ( 006e77f21 )` |
| K7GW | `Trojan ( 006e77f21 )` |
| Kaspersky | `Trojan-Banker.Win32.ClipBanker.aobq` |
| Lionic | `Trojan.Win32.ClipBanker.Z!c` |
| Malwarebytes | `Trojan.CoinMiner` |
| MaxSecure | `Trojan.Malware.698869727.susgen` |
| McAfeeD | `ti!A2CD8DD6066F` |
| MicroWorld-eScan | `Trojan.GenericKD.82306658` |
| Microsoft 🛡️ | `Trojan:Win32/Wacatac.B!ml` |
| Paloalto | `generic.ml` |
| Panda | `Trj/GdSda.A` |
| Rising | `Exploit.Vulndriver!8.1B9F1 (TFE:5:ImrYhyLJKHV)` |
| Sangfor | `Banker.Win32.Clipbanker.Vfaq` |
| Sophos | `Mal/Generic-S` |
| Symantec | `ML.Attribute.HighConfidence` |
| TACHYON | `Banker/W64.Express.3464192` |
| Tencent | `OB:Trojan.Win32.Clipbanker.16010755` |
| TrellixENS | `Artemis!E947B796756D` |
| TrendMicro | `Trojan.Win64.CLIPBANKER.TL0101KP26ZZ` |
| TrendMicro-HouseCall | `Trojan.Win64.CLIPBANKER.TL0101KP26ZZ` |
| VIPRE | `Trojan.GenericKD.82306658` |
| Varist | `W64/ABlTrojan.BHTP-8252` |
| Yandex | `Trojan.Agent_AGen!S6vasf9+x0k` |
| alibabacloud | `Trojan:Win/Agent_AGen.RXZ` |

### [c56cdf67fac498cc1d75…](https://bazaar.abuse.ch/sample/c56cdf67fac498cc1d75ef3735ea0a530160a7cef5200407ad7bf775d111c925/)

- **Familie:** Trojan.GenericKDZ.122276
- **Erkannt von:** 35 von 72 Engines (48.6%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Trojan.GenericKDZ.122276
- **VT-Reputation:** 0
- **Microsoft Defender:** ✓ **JA** – `Trojan.GenericKDZ.122276`

**Erkennende Engines (35/72):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Trojan.GenericKDZ.122276` |
| APEX | `Malicious` |
| AVG | `Win64:MalwareX-gen [Hack]` |
| AhnLab-V3 | `Trojan/Win.Generic.R810206` |
| Antiy-AVL | `Trojan/Win32.Agent` |
| Arcabit | `Trojan.Generic.D1DDA4` |
| Avast | `Win64:MalwareX-gen [Hack]` |
| Avira | `TR/W64.MalwareX` |
| BitDefender 🛡️ | `Trojan.GenericKDZ.122276` |
| Bkav | `W32.Malware.EA09C30F` |
| CTX | `exe.trojan.generic` |
| CrowdStrike | `win/malicious_confidence_90% (D)` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `BackDoor.XWorm.464` |
| ESET-NOD32 | `Win64/Agent_AGen.RPA trojan` |
| Elastic | `malicious (high confidence)` |
| Emsisoft | `Trojan.GenericKDZ.122276 (B)` |
| F-Secure | `Trojan.TR/W64.MalwareX` |
| Fortinet | `W64/Agent_AGen.RPA!tr` |
| GData | `Trojan.GenericKDZ.122276` |
| Google | `Detected` |
| Gridinsoft | `Trojan.Win64.Agent.oa!s1` |
| K7AntiVirus | `Trojan ( 006e77f21 )` |
| K7GW | `Trojan ( 006e77f21 )` |
| Malwarebytes | `Trojan.CoinMiner` |
| McAfeeD | `ti!C56CDF67FAC4` |
| MicroWorld-eScan | `Trojan.GenericKDZ.122276` |
| Microsoft 🛡️ | `Trojan:Win32/Wacatac.B!ml` |
| Panda | `Trj/GdSda.A` |
| Rising | `Exploit.Vulndriver!8.1B9F1 (TFE:5:ImrYhyLJKHV)` |
| Symantec | `ML.Attribute.HighConfidence` |
| Tencent | `OB:Trojan.Win32.Clipbanker.16010755` |
| VIPRE | `Trojan.GenericKDZ.122276` |
| Varist | `W64/Agent.NHIW` |
| Yandex | `Trojan.Agent_AGen!S6vasf9+x0k` |

### [fee1986c47117867f492…](https://bazaar.abuse.ch/sample/fee1986c47117867f492ea331ee9492e3c8e4c68079cc1ffae6a5e464798670c/)

- **Familie:** Trojan.GenericKDZ.122276
- **Erkannt von:** 35 von 72 Engines (48.6%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Trojan.GenericKDZ.122276
- **VT-Reputation:** 0
- **Microsoft Defender:** ✓ **JA** – `Trojan.GenericKDZ.122276`

**Erkennende Engines (35/72):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Trojan.GenericKDZ.122276` |
| APEX | `Malicious` |
| AVG | `Win64:MalwareX-gen [Hack]` |
| AhnLab-V3 | `Trojan/Win.Generic.R810206` |
| Antiy-AVL | `Trojan/Win32.Agent` |
| Arcabit | `Trojan.Generic.D1DDA4` |
| Avast | `Win64:MalwareX-gen [Hack]` |
| Avira | `TR/W64.MalwareX` |
| BitDefender 🛡️ | `Trojan.GenericKDZ.122276` |
| Bkav | `W32.Malware.AA2FB8E4` |
| CTX | `exe.trojan.generic` |
| CrowdStrike | `win/malicious_confidence_90% (D)` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `BackDoor.XWorm.464` |
| ESET-NOD32 | `Win64/Agent_AGen.RPA trojan` |
| Elastic | `malicious (high confidence)` |
| Emsisoft | `Trojan.GenericKDZ.122276 (B)` |
| F-Secure | `Trojan.TR/W64.MalwareX` |
| Fortinet | `W64/Agent_AGen.RPA!tr` |
| GData | `Trojan.GenericKDZ.122276` |
| Google | `Detected` |
| Gridinsoft | `Trojan.Win64.Agent.oa!s1` |
| K7AntiVirus | `Trojan ( 006e77f21 )` |
| K7GW | `Trojan ( 006e77f21 )` |
| Malwarebytes | `Trojan.CoinMiner` |
| McAfeeD | `ti!FEE1986C4711` |
| MicroWorld-eScan | `Trojan.GenericKDZ.122276` |
| Microsoft 🛡️ | `Trojan:Win32/Wacatac.B!ml` |
| Panda | `Trj/GdSda.A` |
| Rising | `Exploit.Vulndriver!8.1B9F1 (TFE:5:ImrYhyLJKHV)` |
| Symantec | `ML.Attribute.HighConfidence` |
| Tencent | `OB:Trojan.Win32.Clipbanker.16010755` |
| VIPRE | `Trojan.GenericKDZ.122276` |
| Varist | `W64/Agent.NHIW` |
| Yandex | `Trojan.Agent_AGen!S6vasf9+x0k` |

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

- **exe** (70×)
- **elf** (15×)
- **Mirai** (9×)
- **Prometei** (7×)
- **SalatStealer** (7×)
- **SilentNet** (7×)
- **QuasarRAT** (6×)
- **Torii** (5×)
- **signed** (4×)
- **AsyncRAT** (4×)
- **njrat** (4×)
- **CoinMiner** (4×)
- **upx-dec** (3×)
- **upx** (3×)
- **cowrie** (3×)

## Änderungen – 24h-Vergleich

- ↓ **unbekannt** -4 (45→41)
- ↓ **Mirai** -5 (16→11)
- ↑ **SalatStealer** +7 (1→8)
- ↓ **Prometei** -2 (9→7)
- neu: **SilentNet** (7)
- neu: **QuasarRAT** (6)
- ↑ **AsyncRAT** +3 (1→4)
- ↑ **njrat** +3 (1→4)
- neu: **CoinMiner** (4)
- neu: **Trojan.GenericKDZ.122276** (2)
- weg: **CatStorm** (war 2)

## Änderungen – 7d-Vergleich

- ↑ **unbekannt** +1 (40→41)
- ↓ **Mirai** -6 (17→11)
- neu: **SalatStealer** (8)
- ↑ **Prometei** +1 (6→7)
- neu: **SilentNet** (7)
- neu: **QuasarRAT** (6)
- ↑ **AsyncRAT** +3 (1→4)
- ↑ **njrat** +2 (2→4)
- ↑ **CoinMiner** +3 (1→4)
- neu: **Trojan.GenericKDZ.122276** (2)
- weg: **Snowlight** (war 4)
- weg: **WARDENStealer** (war 3)
- weg: **EasyShell** (war 5)
- weg: **CatStorm** (war 2)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 3.638 MB |
| σ Dateigröße | 9.111 MB |
| Ø Risiko-Score | 56.1/100 |
| Ø Klassifikations-Konfidenz | 57.7% |
| Samples mit VT | 5/101 |
| Samples mit MITRE | 26/101 |
| Eindeutige Familien | 16 |
| Eindeutige Tags | 35 |
| Unbekannte Familien | 5 (5.0%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 00:57 | [98e26052157c…](https://bazaar.abuse.ch/sample/98e26052157cc8bad989fd2eceab0df0b3e48729c63490b2e936a1944b1146f7/) | `elf` | unbekannt | 43.2 | – | – | 🇳🇱NL |
| 00:56 | [171fcc709ece…](https://bazaar.abuse.ch/sample/171fcc709ece48829360e77fff80e4ba03a17ff5cf99677c78b6735e2ceeebc3/) | `elf` | Mirai | 84.4 | – | – | 🇳🇱NL |
| 00:56 | [be4eec00cbbe…](https://bazaar.abuse.ch/sample/be4eec00cbbeab56d7f382b0b8308fd453fe98d182d36f6d90f419235bb7b75e/) | `elf` | Mirai | 84.4 | – | – | 🇳🇱NL |
| 00:56 | [3d39b4ac20bd…](https://bazaar.abuse.ch/sample/3d39b4ac20bd628635b832b9fc6508bd3799021f2d6084cd2168765ccce01921/) | `elf` | Mirai | 84.4 | – | – | 🇳🇱NL |
| 00:55 | [fa198c186041…](https://bazaar.abuse.ch/sample/fa198c186041f6c704c4b19bbab5452b2b7f3daa0985e734943966990e011e5f/) | `elf` | Mirai | 84.4 | – | – | 🇳🇱NL |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 29.11.2026 01:05 UTC*