# MalwareBazaar – 16.12.2026 22:57 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `9052573ef6bc5a1d9b49…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **39** |
| Höchster Score | **90.1/100** – d8cb8f0af49ec581… |
| Häufigste Familie | **unbekannt** (62x) |
| Häufigster Typ | **elf** (47x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 4 Samples |
| MITRE gemappt | 11 Samples |
| Ø Dateigröße | 5.99 MB (σ=11.75) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 47 | 46.5%  █████████ |
| `exe` | 36 | 35.6%  ███████ |
| `zip` | 9 | 8.9%  █ |
| `js` | 3 | 3.0%   |
| `hta` | 1 | 1.0%   |
| `dll` | 1 | 1.0%   |
| `iso` | 1 | 1.0%   |
| `7z` | 1 | 1.0%   |
| `xlsx` | 1 | 1.0%   |
| `sh` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 62 | 61.4% |
| 2 | VisionBot | 23 | 22.8% |
| 3 | Mirai | 9 | 8.9% |
| 4 | Prometei | 2 | 2.0% |
| 5 | njrat | 1 | 1.0% |
| 6 | Formbook | 1 | 1.0% |
| 7 | RemusStealer | 1 | 1.0% |
| 8 | Linux | 1 | 1.0% |
| 9 | Tofsee | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Linux-Malware | 37 | 36.6% | 45% |
| Infostealer | 21 | 20.8% | 76% |
| Windows-Malware | 14 | 13.9% | 35% |
| Botnet/IoT | 10 | 9.9% | 92% |
| RAT | 5 | 5.0% | 79% |
| Andere / Unbekannt | 4 | 4.0% | 20% |
| Skript/Dropper | 3 | 3.0% | 35% |
| Loader | 2 | 2.0% | 75% |
| Backdoor | 2 | 2.0% | 75% |
| Trojaner | 2 | 2.0% | 65% |
| Maldoc | 1 | 1.0% | 35% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 39 | 38.6% |
| 🟠 HOCH | 3 | 3.0% |
| 🟡 MITTEL | 55 | 54.5% |
| 🟢 NIEDRIG | 4 | 4.0% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [d8cb8f0af49ec5…](https://bazaar.abuse.ch/sample/d8cb8f0af49ec581f723dc93508c76a00f5c711f6f14533bcc52f5257d76c504/) | Formbook | Infostealer | **90.1** | 🔴 KRITISCH | – | – | ? |
| [a16047aaeba4cb…](https://bazaar.abuse.ch/sample/a16047aaeba4cb76129bf8d3378115c471f1e9e550ce3b61205787a46e68d2c1/) | njrat | RAT | **89.4** | 🔴 KRITISCH | – | – | ? |
| [3d0cc7d661c47e…](https://bazaar.abuse.ch/sample/3d0cc7d661c47e43b87853ba45d5c64fbe9ec669a0068bc37bb39c4579951fbc/) | unbekannt | Backdoor | **83.4** | 🔴 KRITISCH | – | – | ? |
| [c76e7a17ac450f…](https://bazaar.abuse.ch/sample/c76e7a17ac450f2dc0d763763c8ff9a0f571fd3276cd4f0497e4715c34ee5238/) | unbekannt | Backdoor | **83.4** | 🔴 KRITISCH | – | – | ? |
| [1a273823f34cec…](https://bazaar.abuse.ch/sample/1a273823f34cec71993b6ab078c2e794a03c222b5466e10faa50900bf841d596/) | Mirai | Botnet/IoT | **83.2** | 🔴 KRITISCH | – | – | ? |
| [2a2634d16bae3d…](https://bazaar.abuse.ch/sample/2a2634d16bae3d96c82553b1fb7359323ba36facae30bc053da1a10e18a905c1/) | Mirai | Botnet/IoT | **82.8** | 🔴 KRITISCH | – | – | ? |
| [bffef9b934dc1f…](https://bazaar.abuse.ch/sample/bffef9b934dc1fe5e887b6cf96c56d0a39b49b05bb20718896a29b4fbd9184e6/) | unbekannt | Infostealer | **82.2** | 🔴 KRITISCH | – | – | ? |
| [bca6c26e406f27…](https://bazaar.abuse.ch/sample/bca6c26e406f27d14ac1bf97257b405f63f7b9b2a51e0eb5000835c2ea56d68e/) | Mirai | Botnet/IoT | **82.1** | 🔴 KRITISCH | – | – | ? |
| [e7b99566b9bf32…](https://bazaar.abuse.ch/sample/e7b99566b9bf32895ed581c016f67b69553010471d994f55763a558443dee070/) | unbekannt | Infostealer | **82.0** | 🔴 KRITISCH | – | – | ? |
| [94088e3a42ca30…](https://bazaar.abuse.ch/sample/94088e3a42ca303f09e8b1f10a89f46600b2178d7883cfa0f3c9a93319e86d48/) | unbekannt | Infostealer | **82.0** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.1% Erkennungsrate (6755/8331 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.1% | 6755/8331 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.5% | 6454/8331 |
| 6 | Kaspersky | 75.3% | 6270/8330 |
| 7 | Ad-Aware | 75.0% | 3/4 |
| 8 | Google | 71.3% | 5933/8327 |
| 9 | Rising | 68.6% | 5713/8331 |
| 10 | Varist | 66.1% | 5502/8326 |
| 11 | Tencent | 65.3% | 5293/8105 |
| 12 | Avast | 64.8% | 5395/8327 |
| 13 | AVG | 64.8% | 5395/8326 |
| 14 | huorong | 61.2% | 5097/8322 |
| 15 | McAfeeD | 61.0% | 5081/8323 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 53 | 52.5% |
| 🪟 Windows | 34 | 33.7% |
| 📦 Archiv | 11 | 10.9% |
| ❓ Unbekannt | 2 | 2.0% |
| 📄 Dokument | 1 | 1.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 88 | 87.1% |
| MaaS-Loader | 6 | 5.9% |
| C2 / Nachladen | 3 | 3.0% |
| Drive-By / Exploit-Kit | 3 | 3.0% |
| Phishing / E-Mail-Anhang | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 37 | 36.6% |
| 2 | 🇺🇸 US | 29 | 28.7% |
| 3 | 🇫🇷 FR | 23 | 22.8% |
| 4 | 🇭🇺 HU | 7 | 6.9% |
| 5 | 🇳🇱 NL | 3 | 3.0% |
| 6 | 🇨🇭 CH | 1 | 1.0% |
| 7 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 11 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 9 |
| Lateral Movement | 9 |
| Collection | 2 |
| Command and Control | 1 |
| Credential Access | 1 |

<details><summary>d8cb8f0af49ec581f723… – Formbook | 🔴 KRITISCH 90.1/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Credential Access | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |
| Collection | [T1005](https://attack.mitre.org/techniques/T1005/) | Data from Local System |

</details>
<details><summary>a16047aaeba4cb76129b… – njrat | 🔴 KRITISCH 89.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>1a273823f34cec71993b… – Mirai | 🔴 KRITISCH 83.2/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [a59ee271853e7d613885…](https://bazaar.abuse.ch/sample/a59ee271853e7d61388549b1b10fe38eaedc3e5567ffa8ab0251049dd87b80ae/)

- **Familie:** VisionBot
- **Erkannt von:** 7 von 73 Engines (9.6%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** Linux/DDoS.Agent.JR trojan
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (7/73):**

| Engine | Erkannter Name |
|--------|----------------|
| DrWeb | `Linux.BackDoor.Vision.161` |
| ESET-NOD32 | `Linux/DDoS.Agent.JR trojan` |
| Kaspersky | `HEUR:Trojan.Linux.Agent.zb` |
| Microsoft 🛡️ | `Trojan:Script/Wacatac.B!ml` |
| Rising | `Backdoor.Mirai/Linux!1.14E0C (CLASSIC)` |
| Tamiza | `Trojan:Linux/IotBotnet.T3` |
| huorong | `Trojan/Linux.Mirai.kx` |

### [0c5944295b1ad6ec4385…](https://bazaar.abuse.ch/sample/0c5944295b1ad6ec438570ab20f39f344856f49ee8927389d9172839021bd876/)

- **Familie:** Mirai
- **Erkannt von:** 25 von 73 Engines (34.2%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Linux/Mirai-FROZ!57745045580B
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (25/73):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:Agent-AYQ [Trj]` |
| Antiy-AVL | `Trojan/Linux.Multiverze` |
| Avast | `ELF:Agent-AYQ [Trj]` |
| Avast-Mobile | `ELF:Gafgyt-KS [Trj]` |
| Avira | `TR/LINUX.Agent.AYQ` |
| ClamAV | `Unix.Trojan.Mirai-10058997-0` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.Mirai.10808` |
| ESET-NOD32 | `Linux/Mirai.FTI trojan` |
| Elastic | `Linux.Trojan.Gafgyt` |
| F-Secure | `Trojan.TR/LINUX.Agent.AYQ` |
| Google | `Detected` |
| Ikarus | `Trojan.Linux.Mirai` |
| Kaspersky | `HEUR:Backdoor.Linux.Mirai.h` |
| MaxSecure | `linux.gafgyt.181120.a.YR` |
| Microsoft 🛡️ | `Trojan:Script/Wacatac.B!ml` |
| Rising | `Backdoor.Mirai/Linux!1.14387 (CLASSIC)` |
| SentinelOne | `Static AI - Malicious ELF` |
| Skyhigh | `Linux/Mirai-FROZ!57745045580B` |
| Sophos | `Linux/DDoS-FP` |
| Symantec | `Linux.Mirai!g2` |
| Tamiza | `ML:Linux/Generic.T5` |
| TrellixENS | `Linux/Mirai-FROZ!57745045580B` |
| ZoneAlarm | `Linux/DDoS-FP` |
| huorong | `Trojan/Linux.Mirai.b` |

### [b557cabd8bbe3b1ec801…](https://bazaar.abuse.ch/sample/b557cabd8bbe3b1ec801614801c010c239735f94b7b37d740fe48b1a978ba6ec/)

- **Familie:** Linux
- **Erkannt von:** 22 von 73 Engines (30.1%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Gen:Variant.Linux.Mirai.33
- **VT-Reputation:** 0
- **Microsoft Defender:** ✓ **JA** – `Gen:Variant.Linux.Mirai.33`

**Erkennende Engines (22/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Gen:Variant.Linux.Mirai.33` |
| AVG | `ELF:Mirai-CHM [Bot]` |
| Arcabit | `Trojan.Linux.Mirai.33` |
| Avast | `ELF:Mirai-CHM [Bot]` |
| Avast-Mobile | `ELF:Mirai-CQU [Trj]` |
| Avira | `TR/LINUX.Mirai.CHM` |
| BitDefender 🛡️ | `Gen:Variant.Linux.Mirai.33` |
| CTX | `elf.unknown.mirai` |
| Cynet | `Malicious (score: 99)` |
| Emsisoft | `Gen:Variant.Linux.Mirai.33 (B)` |
| F-Secure | `Trojan.TR/LINUX.Mirai.CHM` |
| GData | `Gen:Variant.Linux.Mirai.33` |
| Lionic | `Trojan.Linux.Generic.4!c` |
| McAfeeD | `ti!B557CABD8BBE` |
| MicroWorld-eScan | `Gen:Variant.Linux.Mirai.33` |
| Rising | `Backdoor.Mirai/Linux!1.141B6 (CLASSIC)` |
| Sophos | `Mal/Generic-S` |
| Tamiza | `Trojan:Linux/IotBotnet.T3` |
| Tencent | `Linux.Trojan.Linux.Dplw` |
| VIPRE | `Gen:Variant.Linux.Mirai.33` |
| alibabacloud | `DDoS:Linux/Mirai.CTW` |
| huorong | `Trojan/Linux.CoinMiner.bk` |

### [9052573ef6bc5a1d9b49…](https://bazaar.abuse.ch/sample/9052573ef6bc5a1d9b490ba350e6cc778e4b8e82507745437d68ce11fa237fba/) ⭐ **WOCHEN-SAMPLE**

- **Familie:** Tofsee
- **Erkannt von:** 11 von 73 Engines (15.1%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** malicious (high confidence)
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (11/73):**

| Engine | Erkannter Name |
|--------|----------------|
| APEX | `Malicious` |
| CrowdStrike | `win/malicious_confidence_60% (W)` |
| DeepInstinct | `MALICIOUS` |
| ESET-NOD32 | `Generik.NCOIXEB trojan` |
| Elastic | `malicious (high confidence)` |
| GData | `Win32.Trojan.Agent.USJKU2` |
| Ikarus | `Trojan.SuspectCRC` |
| Rising | `Trojan.Undefined!8.1327C (CLOUD)` |
| Sangfor | `Trojan.Win32.Agent.Vxr9` |
| Sophos | `Mal/Generic-S` |
| alibabacloud | `Trojan:Win/Generik.NWXA!PC` |


## Top Tags

- **elf** (47×)
- **exe** (36×)
- **VisionBot** (18×)
- **WARDENStealer** (12×)
- **signed** (9×)
- **Mirai** (9×)
- **zip** (8×)
- **ClickFix** (7×)
- **upx-dec** (7×)
- **upx** (7×)
- **SilverFox** (4×)
- **ValleyRAT** (4×)
- **cowrie** (4×)
- **honeypot** (4×)
- **js** (3×)

## Änderungen – 24h-Vergleich

- ↓ **unbekannt** -6 (68→62)
- ↑ **VisionBot** +22 (1→23)
- ↓ **Mirai** -17 (26→9)
- ↓ **Prometei** -2 (4→2)
- neu: **njrat** (1)
- neu: **Formbook** (1)
- neu: **Linux** (1)
- neu: **Tofsee** (1)

## Änderungen – 7d-Vergleich

- ↑ **unbekannt** +17 (45→62)
- ↑ **VisionBot** +16 (7→23)
- ↓ **Mirai** -24 (33→9)
- ↓ **Prometei** -4 (6→2)
- neu: **njrat** (1)
- neu: **Formbook** (1)
- neu: **RemusStealer** (1)
- neu: **Linux** (1)
- neu: **Tofsee** (1)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 5.990 MB |
| σ Dateigröße | 11.746 MB |
| Ø Risiko-Score | 56.7/100 |
| Ø Klassifikations-Konfidenz | 56.6% |
| Samples mit VT | 4/101 |
| Samples mit MITRE | 11/101 |
| Eindeutige Familien | 9 |
| Eindeutige Tags | 63 |
| Unbekannte Familien | 4 (4.0%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 22:51 | [bffef9b934dc…](https://bazaar.abuse.ch/sample/bffef9b934dc1fe5e887b6cf96c56d0a39b49b05bb20718896a29b4fbd9184e6/) | `exe` | unbekannt | 82.2 | – | – | 🇺🇸US |
| 22:44 | [e7b99566b9bf…](https://bazaar.abuse.ch/sample/e7b99566b9bf32895ed581c016f67b69553010471d994f55763a558443dee070/) | `exe` | unbekannt | 82.0 | – | – | 🇺🇸US |
| 22:42 | [94088e3a42ca…](https://bazaar.abuse.ch/sample/94088e3a42ca303f09e8b1f10a89f46600b2178d7883cfa0f3c9a93319e86d48/) | `zip` | unbekannt | 82.0 | – | – | 🇺🇸US |
| 22:40 | [7801de5691cd…](https://bazaar.abuse.ch/sample/7801de5691cd71cce58769c6a72431c9f7fe5267f792682e4b343a83bb3ee322/) | `js` | unbekannt | 38.9 | – | – | 🇺🇸US |
| 22:39 | [94b34d8c3fd4…](https://bazaar.abuse.ch/sample/94b34d8c3fd49fc6669cc89aae79e8f3974a438948d73a3c02a217f83c9cd985/) | `hta` | unbekannt | 38.8 | – | – | 🇺🇸US |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 16.12.2026 22:57 UTC*