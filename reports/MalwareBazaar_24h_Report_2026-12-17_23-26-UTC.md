# MalwareBazaar – 17.12.2026 23:26 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `9052573ef6bc5a1d9b49…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **34** |
| Höchster Score | **88.9/100** – dc77654c869fb0ec… |
| Häufigste Familie | **unbekannt** (33x) |
| Häufigster Typ | **elf** (73x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 4 Samples |
| MITRE gemappt | 32 Samples |
| Ø Dateigröße | 3.05 MB (σ=9.64) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 73 | 72.3%  ██████████████ |
| `exe` | 11 | 10.9%  ██ |
| `sh` | 7 | 6.9%  █ |
| `zip` | 3 | 3.0%   |
| `cmd` | 2 | 2.0%   |
| `html` | 2 | 2.0%   |
| `rar` | 1 | 1.0%   |
| `js` | 1 | 1.0%   |
| `apk` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 33 | 32.7% |
| 2 | Mirai | 27 | 26.7% |
| 3 | VisionBot | 21 | 20.8% |
| 4 | Prometei | 13 | 12.9% |
| 5 | RustyStealer | 1 | 1.0% |
| 6 | RemcosRAT | 1 | 1.0% |
| 7 | WARDENStealer | 1 | 1.0% |
| 8 | AgentTesla | 1 | 1.0% |
| 9 | Trojan | 1 | 1.0% |
| 10 | Vidar | 1 | 1.0% |
| 11 | Tofsee | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Linux-Malware | 44 | 43.6% | 45% |
| Botnet/IoT | 28 | 27.7% | 94% |
| Andere / Unbekannt | 11 | 10.9% | 20% |
| Windows-Malware | 7 | 6.9% | 35% |
| Infostealer | 5 | 5.0% | 79% |
| Trojaner | 2 | 2.0% | 65% |
| RAT | 1 | 1.0% | 95% |
| Skript/Dropper | 1 | 1.0% | 35% |
| Android-Malware | 1 | 1.0% | 45% |
| Cryptominer | 1 | 1.0% | 75% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 34 | 33.7% |
| 🟠 HOCH | 3 | 3.0% |
| 🟡 MITTEL | 53 | 52.5% |
| 🟢 NIEDRIG | 11 | 10.9% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [dc77654c869fb0…](https://bazaar.abuse.ch/sample/dc77654c869fb0ec0f49bf1f85a150e6c65ed2540797e287640bcfcb687c241b/) | RemcosRAT | RAT | **88.9** | 🔴 KRITISCH | – | – | ? |
| [bf2e4bea38db97…](https://bazaar.abuse.ch/sample/bf2e4bea38db97a35d2767d259fb2ca892409ea225688ba2ea32af66bd0c16a7/) | Vidar | Infostealer | **87.7** | 🔴 KRITISCH | – | – | ? |
| [0dd5a2ced43c92…](https://bazaar.abuse.ch/sample/0dd5a2ced43c92e83ffe7af79b4d8daa2ec697638c25dfdd1ceee75d232d2001/) | Mirai | Botnet/IoT | **84.1** | 🔴 KRITISCH | – | – | ? |
| [d7ce136969b7c9…](https://bazaar.abuse.ch/sample/d7ce136969b7c9ee95b2da234e06285cad24a5d4f97ad84e41a0d7a8a0d539bb/) | Mirai | Botnet/IoT | **83.5** | 🔴 KRITISCH | – | – | ? |
| [bd22b635d863e7…](https://bazaar.abuse.ch/sample/bd22b635d863e799f6fb62a3a8e33430de1a59a0785af486ba5e35e31b403fc2/) | Mirai | Botnet/IoT | **83.5** | 🔴 KRITISCH | – | – | ? |
| [632efe0754f9fa…](https://bazaar.abuse.ch/sample/632efe0754f9fa10bbed71a622c93e85ec82dfc1f2a6de87e83a675975d8923b/) | Mirai | Botnet/IoT | **83.3** | 🔴 KRITISCH | – | – | ? |
| [0109146c77ab72…](https://bazaar.abuse.ch/sample/0109146c77ab72a10003ee13b91cb458088ac27a3c1a9c51b487fac1f9f122c6/) | Mirai | Botnet/IoT | **83.3** | 🔴 KRITISCH | – | – | ? |
| [0e73c8ec65dadd…](https://bazaar.abuse.ch/sample/0e73c8ec65dadd339647aff5963cf5d803a11628006df25bb06261152795af1a/) | Mirai | Botnet/IoT | **83.3** | 🔴 KRITISCH | – | – | ? |
| [ad32734c0ffc6b…](https://bazaar.abuse.ch/sample/ad32734c0ffc6bddc442e40df949d21315a149687c8e7c99c62cf9d180818481/) | Mirai | Botnet/IoT | **83.3** | 🔴 KRITISCH | – | – | ? |
| [35c2cc3ff2680d…](https://bazaar.abuse.ch/sample/35c2cc3ff2680da2c971a62834706b768fe897f406cb5c9fe09f3b46256f39ff/) | Mirai | Botnet/IoT | **83.3** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.0% Erkennungsrate (6763/8347 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.0% | 6763/8347 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.4% | 6464/8347 |
| 6 | Kaspersky | 75.2% | 6276/8346 |
| 7 | Ad-Aware | 75.0% | 3/4 |
| 8 | Google | 71.2% | 5942/8343 |
| 9 | Rising | 68.6% | 5723/8347 |
| 10 | Varist | 66.1% | 5511/8342 |
| 11 | Tencent | 65.2% | 5298/8121 |
| 12 | Avast | 64.7% | 5400/8343 |
| 13 | AVG | 64.7% | 5400/8342 |
| 14 | huorong | 61.2% | 5102/8338 |
| 15 | McAfeeD | 61.0% | 5088/8339 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 80 | 79.2% |
| 🪟 Windows | 12 | 11.9% |
| 📦 Archiv | 4 | 4.0% |
| ❓ Unbekannt | 4 | 4.0% |
| 🤖 Android | 1 | 1.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 99 | 98.0% |
| Drive-By / Exploit-Kit | 1 | 1.0% |
| APK-Sideloading | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 55 | 54.5% |
| 2 | 🇳🇱 NL | 18 | 17.8% |
| 3 | 🇺🇸 US | 10 | 9.9% |
| 4 | 🇭🇺 HU | 6 | 5.9% |
| 5 | 🇦🇹 AT | 5 | 5.0% |
| 6 | 🇨🇭 CH | 4 | 4.0% |
| 7 | 🇫🇷 FR | 1 | 1.0% |
| 8 | 🇨🇦 CA | 1 | 1.0% |
| 9 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 32 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 27 |
| Lateral Movement | 27 |
| Collection | 4 |
| Credential Access | 3 |
| Exfiltration | 3 |
| Command and Control | 1 |
| Impact | 1 |

<details><summary>dc77654c869fb0ec0f49… – RemcosRAT | 🔴 KRITISCH 88.9/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>bf2e4bea38db97a35d27… – Vidar | 🔴 KRITISCH 87.7/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Credential Access | [T1555](https://attack.mitre.org/techniques/T1555/) | Credentials from Password Stores |
| Collection | [T1005](https://attack.mitre.org/techniques/T1005/) | Data from Local System |
| Exfiltration | [T1041](https://attack.mitre.org/techniques/T1041/) | Exfiltration Over C2 Channel |

</details>
<details><summary>0dd5a2ced43c92e83ffe… – Mirai | 🔴 KRITISCH 84.1/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>d7ce136969b7c9ee95b2… – Mirai | 🔴 KRITISCH 83.5/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>bd22b635d863e799f6fb… – Mirai | 🔴 KRITISCH 83.5/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [3670c96dc1d3442bf89b…](https://bazaar.abuse.ch/sample/3670c96dc1d3442bf89bfed680f118b8dfe4429e0f610839efaa502e4977a361/)

- **Familie:** Mirai
- **Erkannt von:** 33 von 73 Engines (45.2%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Gen:Variant.Linux.Mirai.36
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Gen:Variant.Linux.Mirai.36`

**Erkennende Engines (33/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Gen:Variant.Linux.Mirai.36` |
| AVG | `ELF:Mirai-CLQ [Bot]` |
| AhnLab-V3 | `Worm/Linux.Mirai.SE286` |
| Antiy-AVL | `Trojan/Linux.Mirai` |
| Arcabit | `Trojan.Linux.Mirai.36` |
| Avast | `ELF:Mirai-CLQ [Bot]` |
| Avast-Mobile | `ELF:Mirai-COW [Trj]` |
| Avira | `TR/LINUX.Mirai.CLQ` |
| BitDefender 🛡️ | `Gen:Variant.Linux.Mirai.36` |
| CTX | `elf.unknown.mirai` |
| ClamAV | `Unix.Trojan.Mirai-10008934-0` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.Mirai.9821` |
| ESET-NOD32 | `Linux/Mirai.DED trojan` |
| Elastic | `Linux.Generic.Threat` |
| Emsisoft | `Gen:Variant.Linux.Mirai.36 (B)` |
| F-Secure | `Trojan.TR/LINUX.Mirai.CLQ` |
| Fortinet | `ELF/Mirai.FSZ!tr` |
| GData | `Linux.Trojan.Gafgyt.B` |
| Google | `Detected` |
| Ikarus | `Linux.Bot` |
| Kaspersky | `HEUR:Backdoor.Linux.Mirai.oc` |
| McAfeeD | `Trojan:Linux/Mirai.ERC` |
| MicroWorld-eScan | `Gen:Variant.Linux.Mirai.36` |
| Microsoft 🛡️ | `Backdoor:Linux/Gafgyt.BA!xp` |
| Rising | `Backdoor.Mirai/Linux!1.11724 (CLASSIC)` |
| Sangfor | `Suspicious.Linux.Save.a` |
| SentinelOne | `Static AI - Malicious ELF` |
| Tamiza | `Backdoor:Linux/Gafgyt.B` |
| Tencent | `Backdoor.Linux.Mirai.cerra` |
| VIPRE | `Gen:Variant.Linux.Mirai.36` |
| Varist | `E32/Mirai.EN.gen!Camelot` |
| huorong | `Trojan/Linux.Mirai.au!crit` |

### [ffeb493b9316f2779647…](https://bazaar.abuse.ch/sample/ffeb493b9316f2779647ceb559f9f17f55f7ed05eb5b5aad88ddd425b594240b/)

- **Familie:** Trojan
- **Erkannt von:** 6 von 73 Engines (8.2%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** Unix.Trojan.Mirai-10058997-0
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (6/73):**

| Engine | Erkannter Name |
|--------|----------------|
| Antiy-AVL | `Trojan/Linux.Alien` |
| ClamAV | `Unix.Trojan.Mirai-10058997-0` |
| Google | `Detected` |
| Ikarus | `Trojan.Linux.Multiverze` |
| Microsoft 🛡️ | `Trojan:Script/Wacatac.B!ml` |
| Tamiza | `ML:Linux/Generic.T5` |

### [80a315763216a924ea7c…](https://bazaar.abuse.ch/sample/80a315763216a924ea7cc60031e8def4a373f87d39712f3f636a734dfd1aa08d/)

- **Familie:** VisionBot
- **Erkannt von:** 7 von 73 Engines (9.6%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** Linux/DDoS.Agent.JR trojan
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (7/73):**

| Engine | Erkannter Name |
|--------|----------------|
| DrWeb | `Linux.BackDoor.Vision.161` |
| ESET-NOD32 | `Linux/DDoS.Agent.JR trojan` |
| Kaspersky | `HEUR:Trojan.Linux.Agent.zb` |
| Rising | `Trojan.DDoS/Linux!8.1337A (CLOUD)` |
| Tamiza | `Trojan:Linux/IotBotnet.T3` |
| Tencent | `Linux.Trojan.Agent.Eajl` |
| huorong | `Trojan/Linux.Mirai.kx` |

### [9052573ef6bc5a1d9b49…](https://bazaar.abuse.ch/sample/9052573ef6bc5a1d9b490ba350e6cc778e4b8e82507745437d68ce11fa237fba/) ⭐ **WOCHEN-SAMPLE**

- **Familie:** Tofsee
- **Erkannt von:** 23 von 73 Engines (31.5%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Trojan.Win32.Generic.4!c
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (23/73):**

| Engine | Erkannter Name |
|--------|----------------|
| APEX | `Malicious` |
| CrowdStrike | `win/malicious_confidence_60% (W)` |
| DeepInstinct | `MALICIOUS` |
| ESET-NOD32 | `Generik.NCOIXEB trojan` |
| Elastic | `malicious (high confidence)` |
| GData | `Win32.Trojan.Agent.USJKU2` |
| Google | `Detected` |
| Gridinsoft | `Trojan.Win32.Agent.cl` |
| Ikarus | `Trojan.SuspectCRC` |
| Kingsoft | `Win32.Troj.ravartar.v` |
| Lionic | `Trojan.Win32.Generic.4!c` |
| McAfeeD | `ti!9052573EF6BC` |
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

- **elf** (69×)
- **Mirai** (27×)
- **upx-dec** (17×)
- **VisionBot** (14×)
- **honeypot** (13×)
- **Prometei** (13×)
- **exe** (10×)
- **upx** (10×)
- **Torii** (9×)
- **lazaret** (8×)
- **telnet** (8×)
- **sh** (6×)
- **arm** (5×)
- **detect-debug-environment** (4×)
- **Gafgyt** (3×)

## Änderungen – 24h-Vergleich

- ↓ **unbekannt** -36 (69→33)
- ↑ **Mirai** +18 (9→27)
- ↑ **VisionBot** +9 (12→21)
- ↑ **Prometei** +10 (3→13)
- neu: **RustyStealer** (1)
- neu: **RemcosRAT** (1)
- neu: **WARDENStealer** (1)
- neu: **AgentTesla** (1)
- neu: **Trojan** (1)
- neu: **Vidar** (1)

## Änderungen – 7d-Vergleich

- ↓ **unbekannt** -19 (52→33)
- ↑ **VisionBot** +13 (8→21)
- ↑ **Prometei** +9 (4→13)
- neu: **RustyStealer** (1)
- neu: **WARDENStealer** (1)
- neu: **AgentTesla** (1)
- neu: **Trojan** (1)
- neu: **Vidar** (1)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 3.054 MB |
| σ Dateigröße | 9.638 MB |
| Ø Risiko-Score | 54.2/100 |
| Ø Klassifikations-Konfidenz | 57.9% |
| Samples mit VT | 4/101 |
| Samples mit MITRE | 32/101 |
| Eindeutige Familien | 11 |
| Eindeutige Tags | 42 |
| Unbekannte Familien | 11 (10.9%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 22:58 | [eb0585462e9b…](https://bazaar.abuse.ch/sample/eb0585462e9b5eb232a9e14d99ee3db2c6347de77b31bc9f447d7d6c9f9a022e/) | `exe` | RustyStealer | 81.8 | – | – | 🌐HU |
| 22:54 | [f56ea7a3fa0d…](https://bazaar.abuse.ch/sample/f56ea7a3fa0d1d48eeeb5f33db9046f99538d13b8984a6794d512e757aa689a0/) | `exe` | unbekannt | 38.6 | – | – | 🌐HU |
| 22:52 | [0dd5a2ced43c…](https://bazaar.abuse.ch/sample/0dd5a2ced43c92e83ffe7af79b4d8daa2ec697638c25dfdd1ceee75d232d2001/) | `elf` | Mirai | 84.1 | – | – | 🇳🇱NL |
| 22:47 | [ef2019e76554…](https://bazaar.abuse.ch/sample/ef2019e76554418fe4e495ea053c6d6347c50ac116436c7119f8435d340b6fe1/) | `zip` | unbekannt | 32.1 | – | – | 🌐HU |
| 22:31 | [a85db277264a…](https://bazaar.abuse.ch/sample/a85db277264abc83f724474e1138c854dd909e3fd863182d6bd5337c997c7537/) | `sh` | unbekannt | 31.9 | – | – | 🇩🇪DE |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 17.12.2026 23:26 UTC*