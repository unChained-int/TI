# MalwareBazaar – 18.12.2026 18:42 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `9052573ef6bc5a1d9b49…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **31** |
| Höchster Score | **96.4/100** – b190b08b52f0028c… |
| Häufigste Familie | **unbekannt** (69x) |
| Häufigster Typ | **exe** (35x) |
| Hauptplattform | **Windows** |
| VT-angereichert | 5 Samples |
| MITRE gemappt | 25 Samples |
| Ø Dateigröße | 6.74 MB (σ=20.65) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `exe` | 35 | 34.7%  ██████ |
| `js` | 33 | 32.7%  ██████ |
| `elf` | 18 | 17.8%  ███ |
| `sh` | 4 | 4.0%   |
| `dll` | 2 | 2.0%   |
| `iso` | 2 | 2.0%   |
| `gz` | 1 | 1.0%   |
| `msi` | 1 | 1.0%   |
| `ps1` | 1 | 1.0%   |
| `zsh` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 69 | 68.3% |
| 2 | Mirai | 17 | 16.8% |
| 3 | njrat | 3 | 3.0% |
| 4 | WARDENStealer | 3 | 3.0% |
| 5 | RustyStealer | 1 | 1.0% |
| 6 | Meterpreter | 1 | 1.0% |
| 7 | QD:Trojan.GenericKDQ.5187C5D03 | 1 | 1.0% |
| 8 | MeshAgent | 1 | 1.0% |
| 9 | Other:DangerousSig [Trj] | 1 | 1.0% |
| 10 | AsyncRAT | 1 | 1.0% |
| 11 | WannaCry | 1 | 1.0% |
| 12 | RemcosRAT | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Skript/Dropper | 33 | 32.7% | 35% |
| Windows-Malware | 24 | 23.8% | 35% |
| Botnet/IoT | 17 | 16.8% | 95% |
| Andere / Unbekannt | 8 | 7.9% | 20% |
| RAT | 7 | 6.9% | 89% |
| Infostealer | 5 | 5.0% | 75% |
| Trojaner | 3 | 3.0% | 65% |
| Loader | 1 | 1.0% | 75% |
| Ransomware | 1 | 1.0% | 95% |
| Cryptominer | 1 | 1.0% | 75% |
| Android-Malware | 1 | 1.0% | 45% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 31 | 30.7% |
| 🟠 HOCH | 4 | 4.0% |
| 🟡 MITTEL | 58 | 57.4% |
| 🟢 NIEDRIG | 8 | 7.9% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [b190b08b52f002…](https://bazaar.abuse.ch/sample/b190b08b52f0028c34e28758bc2de866d223e206207279c7324fb695b2323048/) | WannaCry | Ransomware | **96.4** | 🔴 KRITISCH | – | – | ? |
| [e18727185562b8…](https://bazaar.abuse.ch/sample/e18727185562b895ef01a1242a441aa2fdc96f85bdf80a7483620d1c45412aef/) | AsyncRAT | RAT | **88.6** | 🔴 KRITISCH | – | – | ? |
| [c8d44933bd34b1…](https://bazaar.abuse.ch/sample/c8d44933bd34b122bd468f494eec8410d5d6787c06ab62b4aa35cccb6b5d7c75/) | njrat | RAT | **88.5** | 🔴 KRITISCH | – | – | ? |
| [6cbab1850d659b…](https://bazaar.abuse.ch/sample/6cbab1850d659bb0ad2667c9b3252c00dde14d678eff3da5cfd46d3d52b8e982/) | njrat | RAT | **88.5** | 🔴 KRITISCH | – | – | ? |
| [01e8c932c0109a…](https://bazaar.abuse.ch/sample/01e8c932c0109aa37be16551989edde24a3bb0a83720b13cb55db2c74d4b8316/) | njrat | RAT | **88.5** | 🔴 KRITISCH | – | – | ? |
| [6f3996e299adc2…](https://bazaar.abuse.ch/sample/6f3996e299adc2154ad4458e06835b442d289fad8cd4d5063900b6af0765bb41/) | RemcosRAT | RAT | **88.3** | 🔴 KRITISCH | – | – | ? |
| [497d897139546f…](https://bazaar.abuse.ch/sample/497d897139546fd799fe82f56896a36f863fd7e9661b54f92a1c0d374602ba42/) | Mirai | Botnet/IoT | **84.3** | 🔴 KRITISCH | – | – | ? |
| [388cd808c61300…](https://bazaar.abuse.ch/sample/388cd808c61300893d144be09f9aa1c39a0ac32bc23cb500a25c425a1272c16f/) | Mirai | Botnet/IoT | **84.3** | 🔴 KRITISCH | – | – | ? |
| [279fbcc8153844…](https://bazaar.abuse.ch/sample/279fbcc8153844c553404c895180798938dff050debd49f8f58858843bd4ad27/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |
| [11fa53217b602f…](https://bazaar.abuse.ch/sample/11fa53217b602fc9d845a0a96addb1d16d4cb4acff8c54d0c602172c661d123a/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.0% Erkennungsrate (6773/8361 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.0% | 6773/8361 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.5% | 6477/8361 |
| 6 | Kaspersky | 75.2% | 6283/8360 |
| 7 | Ad-Aware | 75.0% | 3/4 |
| 8 | Google | 71.2% | 5952/8357 |
| 9 | Rising | 68.6% | 5735/8361 |
| 10 | Varist | 66.1% | 5522/8356 |
| 11 | Tencent | 65.2% | 5307/8135 |
| 12 | Avast | 64.7% | 5408/8357 |
| 13 | AVG | 64.7% | 5408/8356 |
| 14 | huorong | 61.2% | 5110/8352 |
| 15 | McAfeeD | 61.0% | 5095/8353 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🪟 Windows | 38 | 37.6% |
| ❓ Unbekannt | 34 | 33.7% |
| 🐧 Linux | 25 | 24.8% |
| 📦 Archiv | 3 | 3.0% |
| 🤖 Android | 1 | 1.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 63 | 62.4% |
| Drive-By / Exploit-Kit | 33 | 32.7% |
| Phishing / E-Mail-Anhang | 1 | 1.0% |
| Trojanisierte Software | 1 | 1.0% |
| Exploit / N-Day | 1 | 1.0% |
| MaaS-Loader | 1 | 1.0% |
| APK-Sideloading | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇺🇸 US | 71 | 70.3% |
| 2 | 🇩🇪 DE | 14 | 13.9% |
| 3 | 🇳🇱 NL | 4 | 4.0% |
| 4 | 🇨🇭 CH | 2 | 2.0% |
| 5 | 🌐 LT | 2 | 2.0% |
| 6 | 🇭🇺 HU | 2 | 2.0% |
| 7 | 🇯🇵 JP | 2 | 2.0% |
| 8 | 🇨🇳 CN | 1 | 1.0% |
| 9 | 🇫🇷 FR | 1 | 1.0% |
| 10 | 🇨🇦 CA | 1 | 1.0% |
| 11 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 25 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 17 |
| Lateral Movement | 17 |
| Collection | 6 |
| Command and Control | 5 |
| Credential Access | 2 |
| Exfiltration | 2 |
| Execution | 1 |
| Impact | 1 |

<details><summary>e18727185562b895ef01… – AsyncRAT | 🔴 KRITISCH 88.6/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Execution | [T1059](https://attack.mitre.org/techniques/T1059/) | Command and Scripting Interpreter |

</details>
<details><summary>c8d44933bd34b122bd46… – njrat | 🔴 KRITISCH 88.5/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>6cbab1850d659bb0ad26… – njrat | 🔴 KRITISCH 88.5/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>01e8c932c0109aa37be1… – njrat | 🔴 KRITISCH 88.5/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [114892b33d24c8f66b83…](https://bazaar.abuse.ch/sample/114892b33d24c8f66b83ee28a1c1bc6d47226191b8ac4eac3b57f22b16182a5a/)

- **Familie:** QD:Trojan.GenericKDQ.5187C5D03
- **Erkannt von:** 43 von 73 Engines (58.9%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** QD:Trojan.GenericKDQ.5187C5D039
- **VT-Reputation:** 0
- **Microsoft Defender:** ✓ **JA** – `QD:Trojan.GenericKDQ.5187C5D039`

**Erkennende Engines (43/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `QD:Trojan.GenericKDQ.5187C5D039` |
| APEX | `Malicious` |
| AVG | `Win64:Evo-gen [Trj]` |
| Antiy-AVL | `Trojan[Packed]/Win32.VMProtect` |
| Arcabit | `QD:Trojan.GenericQ.5187C5D039` |
| Avast | `Win64:Evo-gen [Trj]` |
| Avira | `TR/W64.Evo` |
| BitDefender 🛡️ | `QD:Trojan.GenericKDQ.5187C5D039` |
| CTX | `exe.trojan.generic` |
| CrowdStrike | `win/malicious_confidence_100% (D)` |
| Cylance | `Unsafe` |
| Cynet | `Malicious (score: 100)` |
| DeepInstinct | `MALICIOUS` |
| ESET-NOD32 | `Win32/Packed.VMProtect.ACX trojan` |
| Elastic | `malicious (high confidence)` |
| Emsisoft | `QD:Trojan.GenericKDQ.5187C5D039 (B)` |
| F-Secure | `Trojan.TR/W64.Evo` |
| Fortinet | `W32/PossibleThreat` |
| GData | `QD:Trojan.GenericKDQ.5187C5D039` |
| Google | `Detected` |
| Gridinsoft | `Trojan.Heur!.02212023` |
| Ikarus | `Trojan.Win32.VMProtect` |
| K7AntiVirus | `Riskware ( 005cdde21 )` |
| K7GW | `Riskware ( 005cdde21 )` |
| Lionic | `Trojan.Win32.GenericKDQ.4!c` |
| Malwarebytes | `Malware.AI.4225434628` |
| MaxSecure | `Trojan.Malware.328790041.susgen` |
| McAfeeD | `Real Protect-LS!EEF307A89BE7` |
| MicroWorld-eScan | `QD:Trojan.GenericKDQ.5187C5D039` |
| Microsoft 🛡️ | `Trojan:Win32/Ravartar!rfn` |
| Paloalto | `generic.ml` |
| Panda | `Trj/PhxBzA.A` |
| Rising | `Trojan.Kryptik@AI.86 (RDML:J1+OT7haOehrx9fyXRlDEg)` |
| Sangfor | `Suspicious.Win32.Save.a` |
| SentinelOne | `Static AI - Suspicious PE` |
| Skyhigh | `Artemis` |
| Sophos | `Mal/Generic-S` |
| Symantec | `ML.Attribute.HighConfidence` |
| Tamiza | `ML:Win64/Generic.T5` |
| Trapmine | `suspicious.low.ml.score` |
| VIPRE | `QD:Trojan.GenericKDQ.5187C5D039` |
| Varist | `W64/ABTrojan.UDHP-0431` |
| alibabacloud | `VirTool:Win/Wacatac.B9nj` |

### [97fb2d026ca5a6ba1bc1…](https://bazaar.abuse.ch/sample/97fb2d026ca5a6ba1bc1a35a0b20fbc13b9286fe0e87616a187e8abb18c1f224/)

- **Familie:** Other:DangerousSig [Trj]
- **Erkannt von:** 15 von 73 Engines (20.5%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Other:DangerousSig [Trj]
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (15/73):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `Other:DangerousSig [Trj]` |
| Avast | `Other:DangerousSig [Trj]` |
| Avira | `TR/Malware` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Adware.Downware.20902` |
| ESET-NOD32 | `Win32/TrojanDownloader.Agent.ITK trojan` |
| F-Secure | `Trojan.TR/Malware` |
| GData | `Generic.Trojan.Agent.LCY7AW` |
| Google | `Detected` |
| Ikarus | `Trojan-Downloader.Win32.Agent` |
| Jiangmin | `Trojan.Generic.dmckm` |
| Symantec | `Trojan.Gen.MBT` |
| Tencent | `Win32.Trojan-Downloader.Oader.Hkjl` |
| Varist | `ABTrojan.XWNS-` |
| alibabacloud | `Trojan[downloader]:Win/Agent.ISJ` |

### [2e7f38082de8d10e2c6b…](https://bazaar.abuse.ch/sample/2e7f38082de8d10e2c6be15aa734e3fa68d78f6c2fa1fe3ed8d9c8765a980b49/)

- **Familie:** Mirai
- **Erkannt von:** 14 von 73 Engines (19.2%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:Hajime-R [Trj]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (14/73):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:Hajime-R [Trj]` |
| Avast | `ELF:Hajime-R [Trj]` |
| Avast-Mobile | `ELF:Mirai-CQP [Trj]` |
| Avira | `TR/LINUX.Hajime.R` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.Mirai.10453` |
| ESET-NOD32 | `Linux/DDoS.Agent.JG trojan` |
| Elastic | `Linux.Exploit.CVE.2018.10562` |
| F-Secure | `Trojan.TR/LINUX.Hajime.R` |
| Fortinet | `ELF/Fgt.6240!tr` |
| Rising | `Backdoor.Mirai/Linux!1.CD3F (CLASSIC)` |
| Tamiza | `Trojan:Linux/KworkerMasq.T3` |
| Tencent | `Trojan.Linux.Mirai.ljtra` |
| huorong | `Trojan/Linux.Mirai.f` |

### [12965f42eceeac04f653…](https://bazaar.abuse.ch/sample/12965f42eceeac04f653543bdafc28b96075f6bf423a47578eb944f6c9e78b2c/)

- **Familie:** Mirai
- **Erkannt von:** 16 von 73 Engines (21.9%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:Hajime-R [Trj]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (16/73):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:Hajime-R [Trj]` |
| Avast | `ELF:Hajime-R [Trj]` |
| Avast-Mobile | `ELF:Mirai-CQP [Trj]` |
| Avira | `TR/LINUX.Hajime.R` |
| ClamAV | `Unix.Trojan.Gafgyt-9939811-0` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.Mirai.10453` |
| ESET-NOD32 | `Linux/DDoS.Agent.JG trojan` |
| Elastic | `Linux.Exploit.CVE.2018.10562` |
| F-Secure | `Trojan.TR/LINUX.Hajime.R` |
| Fortinet | `ELF/Agent.JG!tr` |
| Kaspersky | `HEUR:Exploit.Linux.CVE-2014-8361.a` |
| Rising | `Backdoor.Mirai/Linux!1.13097 (CLASSIC)` |
| Tamiza | `Trojan:Linux/KworkerMasq.T3` |
| Tencent | `Trojan.Linux.Mirai.ljtra` |
| huorong | `Trojan/Linux.Mirai.f` |

### [9052573ef6bc5a1d9b49…](https://bazaar.abuse.ch/sample/9052573ef6bc5a1d9b490ba350e6cc778e4b8e82507745437d68ce11fa237fba/) ⭐ **WOCHEN-SAMPLE**

- **Familie:** Tofsee
- **Erkannt von:** 28 von 73 Engines (38.4%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Trojan.GenericKD.82590750
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Trojan.GenericKD.82590750`

**Erkennende Engines (28/73):**

| Engine | Erkannter Name |
|--------|----------------|
| APEX | `Malicious` |
| Antiy-AVL | `Trojan/Win32.Ravartar` |
| Arcabit | `Trojan.Generic.D4EC3C1E` |
| BitDefender 🛡️ | `Trojan.GenericKD.82590750` |
| CTX | `exe.trojan.generic` |
| CrowdStrike | `win/malicious_confidence_60% (W)` |
| ESET-NOD32 | `Generik.NCOIXEB trojan` |
| Elastic | `malicious (high confidence)` |
| Emsisoft | `Trojan.GenericKD.82590750 (B)` |
| GData | `Win32.Trojan.Agent.USJKU2` |
| Google | `Detected` |
| Gridinsoft | `Trojan.Win32.Agent.cl` |
| Ikarus | `Trojan.SuspectCRC` |
| Kingsoft | `Win32.Troj.ravartar.v` |
| Lionic | `Trojan.Win32.Generic.4!c` |
| McAfeeD | `ti!9052573EF6BC` |
| MicroWorld-eScan | `Trojan.GenericKD.82590750` |
| Microsoft 🛡️ | `Trojan:Win32/Ravartar!rfn` |
| Panda | `Trj/PhxBzA.A` |
| Rising | `Trojan.Undefined!8.1327C (CLOUD)` |
| Sangfor | `Trojan.Win32.Agent.Vxr9` |
| Skyhigh | `BehavesLike.Win32.ObfuscatedPoly.wz` |
| Sophos | `Mal/Generic-S` |
| Symantec | `Trojan.Gen.MBT` |
| TrellixENS | `Artemis!DF37B018C2AC` |
| TrendMicro-HouseCall | `Trojan.Win32.Gen.TL0101LH26ZY` |
| Varist | `W32/ABTrojan.WEWW-7724` |
| alibabacloud | `Trojan:Win/Generik.NWXA!PC` |


## Top Tags

- **exe** (35×)
- **js** (33×)
- **elf** (18×)
- **Mirai** (17×)
- **honeypot** (7×)
- **Hajime** (6×)
- **signed** (5×)
- **arm** (4×)
- **sh** (4×)
- **Torii** (3×)
- **njrat** (3×)
- **RAT** (3×)
- **WARDENStealer** (3×)
- **mips** (3×)
- **x86** (2×)

## Änderungen – 24h-Vergleich

- ↑ **unbekannt** +18 (51→69)
- ↓ **Mirai** -2 (19→17)
- neu: **njrat** (3)
- ↑ **WARDENStealer** +2 (1→3)
- neu: **RustyStealer** (1)
- neu: **Meterpreter** (1)
- neu: **QD:Trojan.GenericKDQ.5187C5D03** (1)
- neu: **MeshAgent** (1)
- neu: **Other:DangerousSig [Trj]** (1)
- neu: **AsyncRAT** (1)
- weg: **VisionBot** (war 8)
- weg: **Prometei** (war 9)
- weg: **CoinMiner** (war 2)

## Änderungen – 7d-Vergleich

- ↑ **unbekannt** +16 (53→69)
- ↓ **Mirai** -7 (24→17)
- neu: **njrat** (3)
- neu: **WARDENStealer** (3)
- neu: **RustyStealer** (1)
- neu: **Meterpreter** (1)
- neu: **QD:Trojan.GenericKDQ.5187C5D03** (1)
- neu: **MeshAgent** (1)
- neu: **Other:DangerousSig [Trj]** (1)
- neu: **AsyncRAT** (1)
- weg: **Prometei** (war 6)
- weg: **VisionBot** (war 10)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 6.742 MB |
| σ Dateigröße | 20.646 MB |
| Ø Risiko-Score | 52.7/100 |
| Ø Klassifikations-Konfidenz | 52.0% |
| Samples mit VT | 5/101 |
| Samples mit MITRE | 25/101 |
| Eindeutige Familien | 13 |
| Eindeutige Tags | 63 |
| Unbekannte Familien | 8 (7.9%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 18:22 | [497d89713954…](https://bazaar.abuse.ch/sample/497d897139546fd799fe82f56896a36f863fd7e9661b54f92a1c0d374602ba42/) | `elf` | Mirai | 84.3 | – | – | 🇩🇪DE |
| 18:21 | [388cd808c613…](https://bazaar.abuse.ch/sample/388cd808c61300893d144be09f9aa1c39a0ac32bc23cb500a25c425a1272c16f/) | `elf` | Mirai | 84.3 | – | – | 🇩🇪DE |
| 18:20 | [279fbcc81538…](https://bazaar.abuse.ch/sample/279fbcc8153844c553404c895180798938dff050debd49f8f58858843bd4ad27/) | `elf` | Mirai | 84.2 | – | – | 🇩🇪DE |
| 18:17 | [11fa53217b60…](https://bazaar.abuse.ch/sample/11fa53217b602fc9d845a0a96addb1d16d4cb4acff8c54d0c602172c661d123a/) | `elf` | Mirai | 84.2 | – | – | 🇩🇪DE |
| 18:13 | [54ec03b7c7f8…](https://bazaar.abuse.ch/sample/54ec03b7c7f896d1ace15274102b3fcb40677cc5d423b708f670b70d71805633/) | `elf` | Mirai | 84.1 | – | – | 🇩🇪DE |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 18.12.2026 18:42 UTC*