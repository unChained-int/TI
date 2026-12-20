# MalwareBazaar – 20.12.2026 19:51 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `9052573ef6bc5a1d9b49…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **61** |
| Höchster Score | **97.1/100** – 2158198c7b8bc3b3… |
| Häufigste Familie | **Mirai** (59x) |
| Häufigster Typ | **elf** (88x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 3 Samples |
| MITRE gemappt | 59 Samples |
| Ø Dateigröße | 1.63 MB (σ=4.12) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 88 | 87.1%  █████████████████ |
| `exe` | 5 | 5.0%   |
| `dll` | 4 | 4.0%   |
| `sh` | 3 | 3.0%   |
| `zip` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | Mirai | 59 | 58.4% |
| 2 | unbekannt | 27 | 26.7% |
| 3 | Prometei | 5 | 5.0% |
| 4 | VisionBot | 5 | 5.0% |
| 5 | Static AI - Suspicious ELF | 1 | 1.0% |
| 6 | Hajime | 1 | 1.0% |
| 7 | Expiro | 1 | 1.0% |
| 8 | WannaCry | 1 | 1.0% |
| 9 | Tofsee | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Botnet/IoT | 59 | 58.4% | 95% |
| Linux-Malware | 29 | 28.7% | 45% |
| Windows-Malware | 6 | 5.9% | 35% |
| Andere / Unbekannt | 4 | 4.0% | 20% |
| Trojaner | 2 | 2.0% | 70% |
| Ransomware | 1 | 1.0% | 95% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 61 | 60.4% |
| 🟠 HOCH | 2 | 2.0% |
| 🟡 MITTEL | 34 | 33.7% |
| 🟢 NIEDRIG | 4 | 4.0% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [2158198c7b8bc3…](https://bazaar.abuse.ch/sample/2158198c7b8bc3b3e97326f3bebd7848ed1dcc8c39f2629e5070a409b683224c/) | WannaCry | Ransomware | **97.1** | 🔴 KRITISCH | – | – | ? |
| [0020b3a98df5a2…](https://bazaar.abuse.ch/sample/0020b3a98df5a2a60394f82cae62fef85294081d953a6211f4946abd7e303868/) | Mirai | Botnet/IoT | **84.5** | 🔴 KRITISCH | – | – | ? |
| [a1141e414f649b…](https://bazaar.abuse.ch/sample/a1141e414f649b85bdc1a6b890138783757499a0b54d8e4131477d849a6d49fd/) | Mirai | Botnet/IoT | **84.5** | 🔴 KRITISCH | – | – | ? |
| [6f35ee828c98f7…](https://bazaar.abuse.ch/sample/6f35ee828c98f74e078b7b1ecb0d0270888cb7552297b21bb0667bac7f2f0156/) | Mirai | Botnet/IoT | **84.5** | 🔴 KRITISCH | – | – | ? |
| [02acda169f5359…](https://bazaar.abuse.ch/sample/02acda169f535943eabe396af453da3c2fb7b7f2dc69ced01e2fadab4f581238/) | Mirai | Botnet/IoT | **84.5** | 🔴 KRITISCH | – | – | ? |
| [16dfacdfdb7113…](https://bazaar.abuse.ch/sample/16dfacdfdb7113a428c4b9da2a85bd5698381bd97181ee998802d768de239e40/) | Mirai | Botnet/IoT | **84.5** | 🔴 KRITISCH | – | – | ? |
| [6c1093dc8ea234…](https://bazaar.abuse.ch/sample/6c1093dc8ea23485fe89b00b6261bba79465e1664037ef5cbc81e743614c5f56/) | Mirai | Botnet/IoT | **84.5** | 🔴 KRITISCH | – | – | ? |
| [30782a8a72040b…](https://bazaar.abuse.ch/sample/30782a8a72040bbc29c620c224e17bec9eb90f3258a5c57c666b204c5aba6053/) | Mirai | Botnet/IoT | **84.5** | 🔴 KRITISCH | – | – | ? |
| [0b45e730cb879b…](https://bazaar.abuse.ch/sample/0b45e730cb879b214d5d40490a9e49655bf4a443ea5740d6ff7c0d2a948e3b44/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [7b6ac1ad6c15aa…](https://bazaar.abuse.ch/sample/7b6ac1ad6c15aa56520b64feddf4421c7b1123558161ddc0eb95983e845a10fb/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.0% Erkennungsrate (6801/8396 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.0% | 6801/8396 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.5% | 6503/8396 |
| 6 | Kaspersky | 75.0% | 6300/8395 |
| 7 | Ad-Aware | 75.0% | 3/4 |
| 8 | Google | 71.2% | 5978/8392 |
| 9 | Rising | 68.6% | 5763/8396 |
| 10 | Varist | 66.1% | 5544/8391 |
| 11 | Tencent | 65.1% | 5322/8170 |
| 12 | Avast | 64.7% | 5428/8392 |
| 13 | AVG | 64.7% | 5428/8391 |
| 14 | Tamiza | 64.1% | 66/103 |
| 15 | huorong | 61.1% | 5128/8387 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 92 | 91.1% |
| 🪟 Windows | 9 | 8.9% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 99 | 98.0% |
| Exploit / N-Day | 2 | 2.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 86 | 85.1% |
| 2 | 🇳🇱 NL | 5 | 5.0% |
| 3 | 🇺🇸 US | 3 | 3.0% |
| 4 | 🇫🇷 FR | 3 | 3.0% |
| 5 | 🌐 MY | 2 | 2.0% |
| 6 | 🇨🇭 CH | 1 | 1.0% |
| 7 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 59 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 59 |
| Lateral Movement | 59 |

<details><summary>0020b3a98df5a2a60394… – Mirai | 🔴 KRITISCH 84.5/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>a1141e414f649b85bdc1… – Mirai | 🔴 KRITISCH 84.5/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>6f35ee828c98f74e078b… – Mirai | 🔴 KRITISCH 84.5/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>02acda169f535943eabe… – Mirai | 🔴 KRITISCH 84.5/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [9c7d6920689e3d882ff7…](https://bazaar.abuse.ch/sample/9c7d6920689e3d882ff76ac55a91e96609308a4ec3761e1bb3f10bd48bef1653/)

- **Familie:** Static AI - Suspicious ELF
- **Erkannt von:** 2 von 73 Engines (2.7%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** Static AI - Suspicious ELF
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (2/73):**

| Engine | Erkannter Name |
|--------|----------------|
| SentinelOne | `Static AI - Suspicious ELF` |
| Tamiza | `ML:Linux/Generic.T5` |

### [b4ec4a215e052b022026…](https://bazaar.abuse.ch/sample/b4ec4a215e052b022026d83c7d999b46b920f6a7f9426989234ffd6d7cbfff4d/)

- **Familie:** Mirai
- **Erkannt von:** 19 von 73 Engines (26.0%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:Mirai-COW [Trj]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (19/73):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:Mirai-COW [Trj]` |
| Antiy-AVL | `Trojan[Backdoor]/Linux.Mirai` |
| Avast | `ELF:Mirai-COW [Trj]` |
| Avast-Mobile | `ELF:Mirai-COW [Trj]` |
| Avira | `TR/LINUX.Mirai.COW` |
| Cynet | `Malicious (score: 99)` |
| ESET-NOD32 | `Linux/Mirai_AGen.AHC trojan` |
| Elastic | `Linux.Generic.Threat` |
| F-Secure | `Trojan.TR/LINUX.Mirai.COW` |
| Google | `Detected` |
| Ikarus | `Linux.Bot` |
| McAfeeD | `Trojan:Linux/Mirai.ERC` |
| Microsoft 🛡️ | `Backdoor:Linux/Mirai.CC!xp` |
| Rising | `Backdoor.Mirai/Linux!1.11724 (CLASSIC)` |
| Sangfor | `Suspicious.Linux.Save.a` |
| SentinelOne | `Static AI - Malicious ELF` |
| Tamiza | `Backdoor:Linux/Gafgyt.B` |
| Varist | `E32/Mirai.DK.gen!Eldorado` |
| huorong | `Trojan/Linux.Mirai.jg` |

### [9052573ef6bc5a1d9b49…](https://bazaar.abuse.ch/sample/9052573ef6bc5a1d9b490ba350e6cc778e4b8e82507745437d68ce11fa237fba/) ⭐ **WOCHEN-SAMPLE**

- **Familie:** Tofsee
- **Erkannt von:** 32 von 73 Engines (43.8%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Trojan.GenericKD.82590750
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Trojan.GenericKD.82590750`

**Erkennende Engines (32/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Trojan.GenericKD.82590750` |
| APEX | `Malicious` |
| Antiy-AVL | `Trojan/Win32.Ravartar` |
| Arcabit | `Trojan.Generic.D4EC3C1E` |
| BitDefender 🛡️ | `Trojan.GenericKD.82590750` |
| CTX | `exe.trojan.generic` |
| CrowdStrike | `win/malicious_confidence_60% (W)` |
| DeepInstinct | `MALICIOUS` |
| ESET-NOD32 | `Generik.NCOIXEB trojan` |
| Elastic | `malicious (high confidence)` |
| Emsisoft | `Trojan.GenericKD.82590750 (B)` |
| GData | `Win32.Trojan.Agent.USJKU2` |
| Google | `Detected` |
| Gridinsoft | `Trojan.Win32.Agent.cl` |
| Ikarus | `Trojan.SuspectCRC` |
| Kingsoft | `Win32.Troj.ravartar.v` |
| Lionic | `Trojan.Win32.Ravartar.4!c` |
| McAfeeD | `ti!9052573EF6BC` |
| MicroWorld-eScan | `Trojan.GenericKD.82590750` |
| Microsoft 🛡️ | `Trojan:Win32/Ravartar!rfn` |
| Paloalto | `generic.ml` |
| Panda | `Trj/PhxBzA.A` |
| Rising | `Trojan.Undefined!8.1327C (CLOUD)` |
| Sangfor | `Trojan.Win32.Agent.Vxr9` |
| Skyhigh | `BehavesLike.Win32.ObfuscatedPoly.wz` |
| Sophos | `Mal/Generic-S` |
| Symantec | `Trojan.Gen.MBT` |
| TrellixENS | `Artemis!DF37B018C2AC` |
| TrendMicro-HouseCall | `Trojan.Win32.Gen.TL0101LH26ZY` |
| VIPRE | `Trojan.GenericKD.82590750` |
| Varist | `W32/ABTrojan.WEWW-7724` |
| alibabacloud | `Trojan:Win/Generik.NWXA!PC` |


## Top Tags

- **elf** (89×)
- **Mirai** (59×)
- **Torii** (55×)
- **honeypot** (15×)
- **Prometei** (5×)
- **upx-dec** (5×)
- **upx** (5×)
- **VisionBot** (5×)
- **arm** (4×)
- **sh** (3×)
- **exe** (3×)
- **dll** (2×)
- **mips** (2×)
- **telnet** (1×)
- **zip** (1×)

## Änderungen – 24h-Vergleich

- ↑ **Mirai** +37 (22→59)
- ↓ **unbekannt** -28 (55→27)
- ↓ **Prometei** -1 (6→5)
- ↓ **VisionBot** -5 (10→5)
- neu: **Static AI - Suspicious ELF** (1)
- neu: **Expiro** (1)
- neu: **WannaCry** (1)

## Änderungen – 7d-Vergleich

- ↑ **Mirai** +39 (20→59)
- ↓ **unbekannt** -28 (55→27)
- ↓ **VisionBot** -4 (9→5)
- neu: **Static AI - Suspicious ELF** (1)
- neu: **Hajime** (1)
- neu: **Expiro** (1)
- neu: **WannaCry** (1)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 1.628 MB |
| σ Dateigröße | 4.118 MB |
| Ø Risiko-Score | 67.6/100 |
| Ø Klassifikations-Konfidenz | 73.6% |
| Samples mit VT | 3/101 |
| Samples mit MITRE | 59/101 |
| Eindeutige Familien | 9 |
| Eindeutige Tags | 23 |
| Unbekannte Familien | 4 (4.0%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 19:50 | [51ad13bcd452…](https://bazaar.abuse.ch/sample/51ad13bcd45219c3c8a7a61884fbc0adb204e5f752f7a36e802ac265a440f3a1/) | `zip` | unbekannt | 32.7 | – | – | 🌐CH |
| 19:48 | [0020b3a98df5…](https://bazaar.abuse.ch/sample/0020b3a98df5a2a60394f82cae62fef85294081d953a6211f4946abd7e303868/) | `elf` | Mirai | 84.5 | – | – | 🇩🇪DE |
| 19:48 | [2b0a11d796b1…](https://bazaar.abuse.ch/sample/2b0a11d796b146bea78d65e3c2b36bb1095d463830c72baacec806732fdfaf72/) | `elf` | unbekannt | 43.3 | – | – | 🇩🇪DE |
| 19:48 | [a1141e414f64…](https://bazaar.abuse.ch/sample/a1141e414f649b85bdc1a6b890138783757499a0b54d8e4131477d849a6d49fd/) | `elf` | Mirai | 84.5 | – | – | 🇩🇪DE |
| 19:48 | [cc73a17153d7…](https://bazaar.abuse.ch/sample/cc73a17153d70e9a5da5127a5ae68e498691ed2ac4d3ba2ca052ebfaf06a1d57/) | `elf` | unbekannt | 43.3 | – | – | 🇩🇪DE |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 20.12.2026 19:51 UTC*