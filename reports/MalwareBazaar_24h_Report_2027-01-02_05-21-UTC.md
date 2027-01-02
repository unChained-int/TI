# MalwareBazaar – 02.01.2027 05:21 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `0cedfa83d196e95c42e7…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **48** |
| Höchster Score | **94.6/100** – 1d6b6cafd59988ed… |
| Häufigste Familie | **unbekannt** (62x) |
| Häufigster Typ | **elf** (51x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 2 Samples |
| MITRE gemappt | 36 Samples |
| Ø Dateigröße | 15.15 MB (σ=27.27) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 51 | 50.5%  ██████████ |
| `apk` | 21 | 20.8%  ████ |
| `exe` | 21 | 20.8%  ████ |
| `sh` | 7 | 6.9%  █ |
| `macho` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 62 | 61.4% |
| 2 | Mirai | 25 | 24.8% |
| 3 | Prometei | 8 | 7.9% |
| 4 | RemusStealer | 1 | 1.0% |
| 5 | Sliver | 1 | 1.0% |
| 6 | Meterpreter | 1 | 1.0% |
| 7 | Hajime | 1 | 1.0% |
| 8 | njrat | 1 | 1.0% |
| 9 | RevStealer | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Linux-Malware | 25 | 24.8% | 45% |
| Botnet/IoT | 25 | 24.8% | 95% |
| RAT | 22 | 21.8% | 76% |
| Windows-Malware | 18 | 17.8% | 35% |
| Andere / Unbekannt | 7 | 6.9% | 20% |
| Loader | 2 | 2.0% | 75% |
| Post-Exploitation | 1 | 1.0% | 95% |
| Trojaner | 1 | 1.0% | 65% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 48 | 47.5% |
| 🟠 HOCH | 3 | 3.0% |
| 🟡 MITTEL | 43 | 42.6% |
| 🟢 NIEDRIG | 7 | 6.9% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [1d6b6cafd59988…](https://bazaar.abuse.ch/sample/1d6b6cafd59988ed0190430ca3ba92f73852889e6f4494e1b1da533bea5bcf6c/) | Sliver | Post-Exploitat | **94.6** | 🔴 KRITISCH | – | – | ? |
| [352dbc99db6616…](https://bazaar.abuse.ch/sample/352dbc99db66164c0674045925956546de2dc878ee6e33a9e8ec740bf23a9885/) | njrat | RAT | **87.8** | 🔴 KRITISCH | – | – | ? |
| [0894f25742f620…](https://bazaar.abuse.ch/sample/0894f25742f62024d761bcf0d845982bee590f5e870c9bd95dad74025b4b8a79/) | Mirai | Botnet/IoT | **83.4** | 🔴 KRITISCH | – | – | ? |
| [0d46d79bd04e05…](https://bazaar.abuse.ch/sample/0d46d79bd04e0506ee8e891cbb0d7d660be34a7ef7537fd1948df44ab996b1d1/) | Mirai | Botnet/IoT | **83.0** | 🔴 KRITISCH | – | – | ? |
| [a5d2e99cd8416e…](https://bazaar.abuse.ch/sample/a5d2e99cd8416eca7924061d302023b3163153bcf3178501aadf00078ef18a23/) | Mirai | Botnet/IoT | **82.9** | 🔴 KRITISCH | – | – | ? |
| [2d13fddcc85640…](https://bazaar.abuse.ch/sample/2d13fddcc85640e84bcc45fa585502b55201203a08f00fbea71e5916edc55935/) | Mirai | Botnet/IoT | **82.8** | 🔴 KRITISCH | – | – | ? |
| [017ecda96eb72b…](https://bazaar.abuse.ch/sample/017ecda96eb72b9bb9cdbccce0f05e2c5661b2896874acbb9e42d3a2be556ab3/) | Mirai | Botnet/IoT | **82.8** | 🔴 KRITISCH | – | – | ? |
| [dd8aa749bdfd94…](https://bazaar.abuse.ch/sample/dd8aa749bdfd947475cd3340cc7d0f1e2c576b107a1cd02c80e65ecdac7cebdb/) | Mirai | Botnet/IoT | **82.7** | 🔴 KRITISCH | – | – | ? |
| [e2c70a2aa229d0…](https://bazaar.abuse.ch/sample/e2c70a2aa229d0a861ff5d05bd2f143463575669740dd9b37786cb941c112288/) | Mirai | Botnet/IoT | **82.7** | 🔴 KRITISCH | – | – | ? |
| [4c2de036e09ba5…](https://bazaar.abuse.ch/sample/4c2de036e09ba57928ad52b74b676b8359553d611cf4c3ba0a964ed68b17de36/) | Mirai | Botnet/IoT | **82.7** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 80.9% Erkennungsrate (6933/8570 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 80.9% | 6933/8570 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.4% | 6634/8570 |
| 6 | Ad-Aware | 75.0% | 3/4 |
| 7 | Kaspersky | 74.6% | 6394/8569 |
| 8 | Google | 71.3% | 6110/8566 |
| 9 | Tamiza | 69.8% | 187/268 |
| 10 | Rising | 68.6% | 5880/8570 |
| 11 | Varist | 65.9% | 5643/8565 |
| 12 | Tencent | 64.9% | 5414/8344 |
| 13 | Avast | 64.7% | 5542/8566 |
| 14 | AVG | 64.7% | 5542/8565 |
| 15 | huorong | 61.1% | 5235/8561 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 58 | 57.4% |
| 🤖 Android | 21 | 20.8% |
| 🪟 Windows | 21 | 20.8% |
| 🍎 macOS | 1 | 1.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 79 | 78.2% |
| APK-Sideloading | 21 | 20.8% |
| MaaS-Loader | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 48 | 47.5% |
| 2 | 🇺🇸 US | 37 | 36.6% |
| 3 | 🇨🇭 CH | 10 | 9.9% |
| 4 | 🇯🇵 JP | 2 | 2.0% |
| 5 | 🇳🇱 NL | 2 | 2.0% |
| 6 | 🇮🇩 ID | 1 | 1.0% |
| 7 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 36 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 25 |
| Lateral Movement | 25 |
| Collection | 11 |
| Credential Access | 10 |
| Exfiltration | 10 |
| Command and Control | 1 |

<details><summary>352dbc99db66164c0674… – njrat | 🔴 KRITISCH 87.8/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>0894f25742f62024d761… – Mirai | 🔴 KRITISCH 83.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>0d46d79bd04e0506ee8e… – Mirai | 🔴 KRITISCH 83.0/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>a5d2e99cd8416eca7924… – Mirai | 🔴 KRITISCH 82.9/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [a5a689e4258b331234c2…](https://bazaar.abuse.ch/sample/a5a689e4258b331234c20b457e23421ff95eb86397e56186b3509a2f7f0097fb/)

- **Familie:** Hajime
- **Erkannt von:** 38 von 74 Engines (51.3%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Trojan.Linux.Agent.HGD
- **VT-Reputation:** 0
- **Microsoft Defender:** ✓ **JA** – `Trojan.Linux.Agent.HGD`

**Erkennende Engines (38/74):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Trojan.Linux.Agent.HGD` |
| AVG | `ELF:Hajime-G [Trj]` |
| AhnLab-V3 | `Downloader/Linux.Hajime.960` |
| Antiy-AVL | `Trojan[Downloader]/Linux.Hajime.a` |
| Arcabit | `Trojan.Linux.Agent.HGD` |
| Avast | `ELF:Hajime-G [Trj]` |
| Avast-Mobile | `ELF:Hajime-G [Trj]` |
| Avira | `TR/LINUX.Hajime.G` |
| BitDefender 🛡️ | `Trojan.Linux.Agent.HGD` |
| CTX | `elf.trojan.generic` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.Mirai.6536` |
| ESET-NOD32 | `Linux/TrojanDownloader.Hajime.A trojan` |
| Emsisoft | `Trojan.Linux.Agent.HGD (B)` |
| F-Secure | `Trojan.TR/LINUX.Hajime.G` |
| Fortinet | `ELF/Hajime.A!tr` |
| GData | `Linux.Trojan-Downloader.Hajime.A` |
| Google | `Detected` |
| Ikarus | `Trojan-Downloader.Linux.Hajime` |
| K7GW | `Trojan ( 0040ff891 )` |
| Kaspersky | `Trojan-Downloader.Linux.NyaDrop.b` |
| Lionic | `Trojan.ELF.Hajime.4!c` |
| MaxSecure | `Downloader.WIN32.290121.Linux.NyaDrop.b.YR` |
| McAfeeD | `ti!A5A689E4258B` |
| MicroWorld-eScan | `Trojan.Linux.Agent.HGD` |
| Microsoft 🛡️ | `TrojanDownloader:Linux/Hajime.A!xp` |
| NANO-Antivirus | `Trojan.ElfArm32.Downloader.fhlevg` |
| Rising | `Downloader.Hajime/Linux!1.C2D4 (CLASSIC)` |
| Sangfor | `Suspicious.Linux.Save.a` |
| Skyhigh | `Linux/Hajime.a` |
| Sophos | `Mal/Generic-S` |
| Tencent | `Trojan.Linux.NyaDrop.bd` |
| TrellixENS | `Linux/Hajime.a` |
| TrendMicro | `Possible_HAJIME.SMLB1` |
| TrendMicro-HouseCall | `Possible_HAJIME.SMLB1` |
| VIPRE | `Trojan.Linux.Agent.HGD` |
| Varist | `E32/Hajime.A.gen!Camelot` |
| huorong | `TrojanDownloader/Linux.Hajime.a` |

### [0cedfa83d196e95c42e7…](https://bazaar.abuse.ch/sample/0cedfa83d196e95c42e73855e847d3f890937b06690ebaee3ea26c7c65b05c1c/) ⭐ **WOCHEN-SAMPLE**

- **Familie:** RevStealer
- **Erkannt von:** 19 von 74 Engines (25.7%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Win64:MalwareX-gen [Misc]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (19/74):**

| Engine | Erkannter Name |
|--------|----------------|
| APEX | `Malicious` |
| AVG | `Win64:MalwareX-gen [Misc]` |
| AhnLab-V3 | `Packed/Win.MalwareX-gen.R815690` |
| Avast | `Win64:MalwareX-gen [Misc]` |
| Avira | `TR/W64.Agent` |
| Bkav | `W32.Malware.5B97FC28` |
| CrowdStrike | `win/malicious_confidence_90% (D)` |
| Cylance | `Unsafe` |
| Cynet | `Malicious (score: 99)` |
| ESET-NOD32 | `Win64/Packed.VMProtect.AC suspicious application` |
| Elastic | `malicious (high confidence)` |
| F-Secure | `Trojan.TR/W64.Agent` |
| Google | `Detected` |
| Ikarus | `Trojan-Spy.Win64.Agent` |
| Malwarebytes | `VMProtect.Trojan.MalPack.DDS` |
| Rising | `Trojan.Convagent!8.12323 (TFE:5:SZGnL9YSXyM)` |
| SentinelOne | `Static AI - Suspicious PE` |
| Symantec | `ML.Attribute.HighConfidence` |
| Tamiza | `ML:Win64/Generic.T5` |


## Top Tags

- **elf** (51×)
- **Mirai** (25×)
- **apk** (21×)
- **exe** (20×)
- **Torii** (19×)
- **signed** (17×)
- **GhostBatRAT** (16×)
- **Vidar** (10×)
- **Prometei** (8×)
- **honeypot** (8×)
- **sh** (7×)
- **next-stage** (6×)
- **RatHat** (5×)
- **arm** (3×)
- **Aisuru** (2×)

## Änderungen – 24h-Vergleich

- ↑ **unbekannt** +11 (51→62)
- ↓ **Mirai** -9 (34→25)
- ↑ **Prometei** +3 (5→8)
- neu: **RemusStealer** (1)
- neu: **Sliver** (1)
- neu: **Meterpreter** (1)
- neu: **Hajime** (1)
- neu: **njrat** (1)
- weg: **VShell** (war 2)
- weg: **GhostBatRAT** (war 2)
- weg: **CoinMiner** (war 2)

## Änderungen – 7d-Vergleich

- ↑ **unbekannt** +10 (52→62)
- ↓ **Mirai** -9 (34→25)
- ↑ **Prometei** +5 (3→8)
- neu: **RemusStealer** (1)
- neu: **Sliver** (1)
- neu: **Meterpreter** (1)
- neu: **Hajime** (1)
- ↓ **njrat** -1 (2→1)
- neu: **RevStealer** (1)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 15.146 MB |
| σ Dateigröße | 27.266 MB |
| Ø Risiko-Score | 60.3/100 |
| Ø Klassifikations-Konfidenz | 61.9% |
| Samples mit VT | 2/101 |
| Samples mit MITRE | 36/101 |
| Eindeutige Familien | 9 |
| Eindeutige Tags | 35 |
| Unbekannte Familien | 7 (6.9%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 05:19 | [ebfe0fba7ef3…](https://bazaar.abuse.ch/sample/ebfe0fba7ef319f42daf752af41abe471dbe095e9ed4fb7989ff556a242270e4/) | `elf` | unbekannt | 43.3 | – | – | 🌐JP |
| 05:19 | [b384e3f4720a…](https://bazaar.abuse.ch/sample/b384e3f4720acde6bb13802f6356ff4dbdb7db8c955292d6855664c12cd46d8e/) | `elf` | unbekannt | 43.3 | – | – | 🇩🇪DE |
| 05:18 | [d02ef4c31b49…](https://bazaar.abuse.ch/sample/d02ef4c31b49870a323e98c6b98ef090ff29f7130aa8882bd5dd677eeb75a17a/) | `elf` | unbekannt | 43.3 | – | – | 🌐JP |
| 05:10 | [5f93b316bef4…](https://bazaar.abuse.ch/sample/5f93b316bef4ebf86ba73df44ce29ac89316c7796c4928781167664b71e48913/) | `apk` | unbekannt | 81.1 | – | – | 🇺🇸US |
| 05:09 | [d7a48b322e28…](https://bazaar.abuse.ch/sample/d7a48b322e289defc318ca4d45f1d318b483fb1ba7f25dc37f7c7bafc02ddc0e/) | `apk` | unbekannt | 81.1 | – | – | 🇺🇸US |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 02.01.2027 05:21 UTC*