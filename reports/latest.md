# MalwareBazaar – 21.12.2026 14:35 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `9052573ef6bc5a1d9b49…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **84** |
| Höchster Score | **84.5/100** – 23692f47f21bf3c2… |
| Häufigste Familie | **FunStealer** (46x) |
| Häufigster Typ | **elf** (54x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 4 Samples |
| MITRE gemappt | 40 Samples |
| Ø Dateigröße | 2.61 MB (σ=2.59) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 54 | 53.5%  ██████████ |
| `exe` | 47 | 46.5%  █████████ |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | FunStealer | 46 | 45.5% |
| 2 | Mirai | 40 | 39.6% |
| 3 | unbekannt | 11 | 10.9% |
| 4 | Prometei | 3 | 3.0% |
| 5 | Tofsee | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Infostealer | 46 | 45.5% | 75% |
| Botnet/IoT | 40 | 39.6% | 95% |
| Linux-Malware | 14 | 13.9% | 45% |
| Trojaner | 1 | 1.0% | 65% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 84 | 83.2% |
| 🟠 HOCH | 3 | 3.0% |
| 🟡 MITTEL | 14 | 13.9% |
| 🟢 NIEDRIG | 0 | 0.0% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [23692f47f21bf3…](https://bazaar.abuse.ch/sample/23692f47f21bf3c2ecf617761c33378e65d83f02526875c99ed3806c12204f01/) | Mirai | Botnet/IoT | **84.5** | 🔴 KRITISCH | – | – | ? |
| [d010e2fe0073c1…](https://bazaar.abuse.ch/sample/d010e2fe0073c1b6052d662af24f6ab3fb962c874d678e4e006733b007df75ca/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [23649d37da0129…](https://bazaar.abuse.ch/sample/23649d37da0129b06c9dfe0963d2f544b40d69c7439fa2a699306a45d01bbc9b/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [86956ca2cfeb69…](https://bazaar.abuse.ch/sample/86956ca2cfeb69d3f814fb816ef2fa4a2cba3640a143a2af863bf368ff5a2fa1/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [38fccdd6111777…](https://bazaar.abuse.ch/sample/38fccdd611177759f10a498c23ae777c47294c959460ae21cf6646a03070ca39/) | Mirai | Botnet/IoT | **84.3** | 🔴 KRITISCH | – | – | ? |
| [7d33c2856b47cb…](https://bazaar.abuse.ch/sample/7d33c2856b47cb937b4a929666d1c66dd2ab42ca387260b2748302ffd32dd258/) | Mirai | Botnet/IoT | **84.3** | 🔴 KRITISCH | – | – | ? |
| [f82630f5e2d110…](https://bazaar.abuse.ch/sample/f82630f5e2d1101f09406cd8753a069a2826d274f03f6356048664b41607e153/) | Mirai | Botnet/IoT | **84.3** | 🔴 KRITISCH | – | – | ? |
| [3fad7989b61903…](https://bazaar.abuse.ch/sample/3fad7989b61903d526759cc08b9488e00821ecfbbd33ee9bd13b2816d8e9b91d/) | Mirai | Botnet/IoT | **84.3** | 🔴 KRITISCH | – | – | ? |
| [383ec7f5ce426a…](https://bazaar.abuse.ch/sample/383ec7f5ce426aae907f6ec246a4b6b701058068d3b9aca2ea2bcd2614b3948f/) | Mirai | Botnet/IoT | **84.3** | 🔴 KRITISCH | – | – | ? |
| [4feeb416194a97…](https://bazaar.abuse.ch/sample/4feeb416194a976e5477d35ca384a43f14e88b0f916e86fdb683cd1de3ccd042/) | Mirai | Botnet/IoT | **84.3** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.0% Erkennungsrate (6812/8410 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.0% | 6812/8410 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.5% | 6517/8410 |
| 6 | Kaspersky | 75.0% | 6306/8409 |
| 7 | Ad-Aware | 75.0% | 3/4 |
| 8 | Google | 71.2% | 5989/8406 |
| 9 | Rising | 68.6% | 5773/8410 |
| 10 | Varist | 66.1% | 5552/8405 |
| 11 | Tencent | 65.1% | 5329/8184 |
| 12 | Avast | 64.7% | 5436/8406 |
| 13 | AVG | 64.7% | 5436/8405 |
| 14 | Tamiza | 63.2% | 74/117 |
| 15 | huorong | 61.1% | 5137/8401 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 54 | 53.5% |
| 🪟 Windows | 47 | 46.5% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 101 | 100.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 54 | 53.5% |
| 2 | 🇫🇷 FR | 46 | 45.5% |
| 3 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 40 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 40 |
| Lateral Movement | 40 |

<details><summary>23692f47f21bf3c2ecf6… – Mirai | 🔴 KRITISCH 84.5/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>d010e2fe0073c1b6052d… – Mirai | 🔴 KRITISCH 84.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>23649d37da0129b06c9d… – Mirai | 🔴 KRITISCH 84.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>86956ca2cfeb69d3f814… – Mirai | 🔴 KRITISCH 84.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>38fccdd611177759f10a… – Mirai | 🔴 KRITISCH 84.3/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [c4fc0f15581aae4ca749…](https://bazaar.abuse.ch/sample/c4fc0f15581aae4ca74952cc4e948ffd5c3a75d16ae25207e2bcb7654c536925/)

- **Familie:** Mirai
- **Erkannt von:** 16 von 73 Engines (21.9%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:Mirai-DDO [Trj]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (16/73):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:Mirai-DDO [Trj]` |
| Antiy-AVL | `Trojan[Backdoor]/Linux.Mirai` |
| Avast | `ELF:Mirai-DDO [Trj]` |
| Avira | `TR/LINUX.Mirai.DDO` |
| Cynet | `Malicious (score: 99)` |
| ESET-NOD32 | `Linux/Mirai_AGen.AHC trojan` |
| F-Secure | `Trojan.TR/LINUX.Mirai.DDO` |
| Fortinet | `ELF/Mirai_AGen.AHC!tr` |
| Google | `Detected` |
| Ikarus | `Trojan.Linux.Mirai` |
| McAfeeD | `Trojan:Linux/Mirai.ERC` |
| Microsoft 🛡️ | `Backdoor:Linux/Mirai.AR!MTB` |
| Sangfor | `Suspicious.Linux.Save.a` |
| Tamiza | `Backdoor:Linux/Gafgyt.B` |
| Tencent | `Backdoor.Linux.Mirai.ck` |
| Varist | `E32/Mirai.AT.gen!Eldorado` |

### [0ee502f5c3f81e928c17…](https://bazaar.abuse.ch/sample/0ee502f5c3f81e928c17b640f9f81022980e8abb2e84c2094acff5be32573c0e/)

- **Familie:** FunStealer
- **Erkannt von:** 37 von 73 Engines (50.7%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Gen:Variant.Stealer.2111
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Gen:Variant.Stealer.2111`

**Erkennende Engines (37/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Gen:Variant.Stealer.2111` |
| APEX | `Malicious` |
| AVG | `Win64:Evo-gen [Trj]` |
| AhnLab-V3 | `Trojan/Win.MalwareX-gen.R799187` |
| Arcabit | `Trojan.Stealer.D83F` |
| Avast | `Win64:Evo-gen [Trj]` |
| Avira | `TR/W64.Evo` |
| BitDefender 🛡️ | `Gen:Variant.Stealer.2111` |
| CTX | `exe.spyware.generic` |
| CrowdStrike | `win/malicious_confidence_90% (W)` |
| Cylance | `Unsafe` |
| Cynet | `Malicious (score: 99)` |
| DeepInstinct | `MALICIOUS` |
| DrWeb | `BackDoor.Spy.4091` |
| ESET-NOD32 | `Win64/GenKryptik_AGen.FZI trojan` |
| Elastic | `malicious (high confidence)` |
| Emsisoft | `Gen:Variant.Stealer.2111 (B)` |
| F-Secure | `Trojan.TR/W64.Evo` |
| Fortinet | `W64/GenKryptik.HVMO!tr` |
| GData | `Gen:Variant.Stealer.2111` |
| Google | `Detected` |
| Ikarus | `Trojan-Spy.Win64.FunStealer` |
| Kingsoft | `malware.kb.a.963` |
| Malwarebytes | `Malware.AI.2728875401` |
| MaxSecure | `Trojan.W32.051126.Lazy.742399.YR` |
| McAfeeD | `ti!0EE502F5C3F8` |
| MicroWorld-eScan | `Gen:Variant.Stealer.2111` |
| Microsoft 🛡️ | `Trojan:Win64/FunStealer.AY!MTB` |
| Rising | `Trojan.Kryptik@AI.100 (RDML:J0mFSh0HZeHOszV5rvEvyQ)` |
| Sophos | `Troj/Krypt-AZY` |
| Symantec | `ML.Attribute.HighConfidence` |
| Tamiza | `Trojan:Win64/Injects.C` |
| Tencent | `Trojan.Win64.Agent.16012997` |
| VIPRE | `Gen:Variant.Stealer.2111` |
| Varist | `W64/Agent.NNG.gen!Eldorado` |
| ZoneAlarm | `Troj/Krypt-AZY` |
| huorong | `Trojan/W64.Loader.ba!crit` |

### [34f86ac85cef96c1001e…](https://bazaar.abuse.ch/sample/34f86ac85cef96c1001ec752a7d89a9f6f8cf76f9df0564120a7d6141c72719b/)

- **Familie:** FunStealer
- **Erkannt von:** 35 von 73 Engines (47.9%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Trojan.Stealer.3044
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Trojan.Stealer.3044`

**Erkennende Engines (35/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Trojan.Stealer.3044` |
| APEX | `Malicious` |
| AVG | `Win64:MalwareX-gen [Cryp]` |
| AhnLab-V3 | `Trojan/Win.MalwareX-gen.R799187` |
| Arcabit | `Trojan.Stealer.DBE4` |
| Avast | `Win64:MalwareX-gen [Cryp]` |
| Avira | `TR/W64.MalwareX` |
| BitDefender 🛡️ | `Trojan.Stealer.3044` |
| CTX | `exe.trojan.generic` |
| CrowdStrike | `win/malicious_confidence_90% (D)` |
| Cylance | `Unsafe` |
| Cynet | `Malicious (score: 99)` |
| DeepInstinct | `MALICIOUS` |
| DrWeb | `Trojan.Packed2.51953` |
| ESET-NOD32 | `Win64/GenKryptik.HVMO trojan` |
| Elastic | `malicious (high confidence)` |
| Emsisoft | `Trojan.Stealer.3044 (B)` |
| F-Secure | `Trojan.TR/W64.MalwareX` |
| Fortinet | `W64/GenKryptik.HVMO!tr` |
| GData | `Trojan.Stealer.3044` |
| Google | `Detected` |
| Ikarus | `Trojan-Spy.Win64.FunStealer` |
| Malwarebytes | `Malware.AI.2728875401` |
| MaxSecure | `Trojan.W32.051126.Lazy.742399.YR` |
| MicroWorld-eScan | `Trojan.Stealer.3044` |
| Microsoft 🛡️ | `Trojan:Win64/Yogi.GB!MTB` |
| Rising | `Trojan.Kryptik@AI.100 (RDML:v3sQcFyilt991+aXH4SsjA)` |
| Sangfor | `Infostealer.Win64.Kryptik.V8v4` |
| Symantec | `ML.Attribute.HighConfidence` |
| Tamiza | `Trojan:Win64/Injects.C` |
| Tencent | `Trojan.Win64.Agent.16006303` |
| VIPRE | `Trojan.Stealer.3044` |
| Varist | `W64/Agent.NNG.gen!Eldorado` |
| Webroot | `Win.Trojan.Gen` |
| huorong | `TrojanSpy/W64.Stealer.abc` |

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

- **elf** (54×)
- **exe** (46×)
- **FunStealer** (46×)
- **Mirai** (40×)
- **Torii** (40×)
- **Prometei** (3×)
- **honeypot** (1×)
- **mips** (1×)

## Änderungen – 24h-Vergleich

- neu: **FunStealer** (46)
- ↓ **Mirai** -2 (42→40)
- ↓ **unbekannt** -17 (28→11)
- ↓ **Prometei** -1 (4→3)
- weg: **VisionBot** (war 15)
- weg: **ConnectWise** (war 2)

## Änderungen – 7d-Vergleich

- neu: **FunStealer** (46)
- ↑ **Mirai** +17 (23→40)
- ↓ **unbekannt** -40 (51→11)
- ↓ **Prometei** -2 (5→3)
- weg: **VisionBot** (war 10)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 2.612 MB |
| σ Dateigröße | 2.590 MB |
| Ø Risiko-Score | 77.0/100 |
| Ø Klassifikations-Konfidenz | 78.7% |
| Samples mit VT | 4/101 |
| Samples mit MITRE | 40/101 |
| Eindeutige Familien | 5 |
| Eindeutige Tags | 8 |
| Unbekannte Familien | 0 (0.0%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 14:30 | [23692f47f21b…](https://bazaar.abuse.ch/sample/23692f47f21bf3c2ecf617761c33378e65d83f02526875c99ed3806c12204f01/) | `elf` | Mirai | 84.5 | – | – | 🇩🇪DE |
| 14:27 | [d010e2fe0073…](https://bazaar.abuse.ch/sample/d010e2fe0073c1b6052d662af24f6ab3fb962c874d678e4e006733b007df75ca/) | `elf` | Mirai | 84.4 | – | – | 🇩🇪DE |
| 14:26 | [3e6ee9244499…](https://bazaar.abuse.ch/sample/3e6ee924449986d7b882807bd93c865e6b9cfc4eb76816d58ee5ab2c12384c76/) | `elf` | unbekannt | 43.2 | – | – | 🇩🇪DE |
| 14:26 | [3a8f39177e7a…](https://bazaar.abuse.ch/sample/3a8f39177e7ab10c1bde78ee83cf45d6dad22ce9f2c583324a3114252b7687cc/) | `elf` | unbekannt | 43.2 | – | – | 🇩🇪DE |
| 14:26 | [41c9a578bd4c…](https://bazaar.abuse.ch/sample/41c9a578bd4c23d8cae46dbb6a5a90c0dd08f0b102153a4397865b244ca59be2/) | `elf` | unbekannt | 43.2 | – | – | 🇩🇪DE |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 21.12.2026 14:35 UTC*