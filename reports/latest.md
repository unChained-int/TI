# MalwareBazaar – 18.12.2026 12:13 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `9052573ef6bc5a1d9b49…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **18** |
| Höchster Score | **89.4/100** – 24b150ca55562f7d… |
| Häufigste Familie | **unbekannt** (44x) |
| Häufigster Typ | **elf** (43x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 4 Samples |
| MITRE gemappt | 11 Samples |
| Ø Dateigröße | 1.81 MB (σ=3.85) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 43 | 42.6%  ████████ |
| `sh` | 19 | 18.8%  ███ |
| `exe` | 13 | 12.9%  ██ |
| `zip` | 5 | 5.0%   |
| `bat` | 4 | 4.0%   |
| `hta` | 3 | 3.0%   |
| `iso` | 2 | 2.0%   |
| `vhd` | 2 | 2.0%   |
| `jar` | 2 | 2.0%   |
| `vbs` | 2 | 2.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 44 | 43.6% |
| 2 | Prometei | 12 | 11.9% |
| 3 | CoinMiner | 10 | 9.9% |
| 4 | Mirai | 7 | 6.9% |
| 5 | VisionBot | 7 | 6.9% |
| 6 | VShell | 3 | 3.0% |
| 7 | WARDENStealer | 3 | 3.0% |
| 8 | njrat | 2 | 2.0% |
| 9 | Pony | 1 | 1.0% |
| 10 | Loki | 1 | 1.0% |
| 11 | TinyNuke | 1 | 1.0% |
| 12 | Koadic | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Linux-Malware | 27 | 26.7% | 45% |
| Andere / Unbekannt | 26 | 25.7% | 20% |
| Cryptominer | 10 | 9.9% | 75% |
| Skript/Dropper | 8 | 7.9% | 35% |
| Botnet/IoT | 7 | 6.9% | 95% |
| Windows-Malware | 7 | 6.9% | 35% |
| RAT | 5 | 5.0% | 87% |
| Infostealer | 5 | 5.0% | 75% |
| Trojaner | 4 | 4.0% | 65% |
| Maldoc | 1 | 1.0% | 35% |
| Loader | 1 | 1.0% | 75% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 18 | 17.8% |
| 🟠 HOCH | 14 | 13.9% |
| 🟡 MITTEL | 40 | 39.6% |
| 🟢 NIEDRIG | 29 | 28.7% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [24b150ca55562f…](https://bazaar.abuse.ch/sample/24b150ca55562f7de73a1319fea8be83c3bf26cae78cf4b29746a8afeea4df6b/) | njrat | RAT | **89.4** | 🔴 KRITISCH | – | – | ? |
| [9ff500735708bd…](https://bazaar.abuse.ch/sample/9ff500735708bd56563e9db3767767dc4721d9204e60c524ab72534d493ec124/) | njrat | RAT | **89.4** | 🔴 KRITISCH | – | – | ? |
| [a3ae873f8510b1…](https://bazaar.abuse.ch/sample/a3ae873f8510b15ea6f0853a8bb91d52dd9ada1aead185f8e9be68ff0ae952b0/) | XWorm | RAT | **88.2** | 🔴 KRITISCH | – | – | ? |
| [f006321578c315…](https://bazaar.abuse.ch/sample/f006321578c3159f4a7475a1a4acd91682d2b84d4f774f6635e27ffe90936469/) | Mirai | Botnet/IoT | **84.3** | 🔴 KRITISCH | – | – | ? |
| [580fc5cb5acfdd…](https://bazaar.abuse.ch/sample/580fc5cb5acfddaad2702875f2b9ddeedca88f8473b051a47f2a45564fac6b38/) | Mirai | Botnet/IoT | **83.4** | 🔴 KRITISCH | – | – | ? |
| [5cf1b10817793b…](https://bazaar.abuse.ch/sample/5cf1b10817793b23833f7f014a720eb3690e3521682e3972e8fd6fd09c18b450/) | Mirai | Botnet/IoT | **83.4** | 🔴 KRITISCH | – | – | ? |
| [67999e1ee80859…](https://bazaar.abuse.ch/sample/67999e1ee8085985d864778535b44dd543f9d492a3b4966af2ab8a42f0d574fb/) | Mirai | Botnet/IoT | **80.9** | 🔴 KRITISCH | – | – | ? |
| [93fe66a86d8ca9…](https://bazaar.abuse.ch/sample/93fe66a86d8ca9c24784305eaeaf1468acf1bbe06d1cacd7b36185d9a4056ad7/) | Mirai | Botnet/IoT | **80.4** | 🔴 KRITISCH | – | – | ? |
| [07a1a2ee42f6d8…](https://bazaar.abuse.ch/sample/07a1a2ee42f6d868303b435b84f14a956ce3d8e77e6a2c2f764d6dc2311a8dba/) | unbekannt | Infostealer | **80.3** | 🔴 KRITISCH | – | – | ? |
| [488a84cc8b55b8…](https://bazaar.abuse.ch/sample/488a84cc8b55b877d2ecf26b465a1d5ff4fd050677baad980d20ef670f844e5e/) | unbekannt | Infostealer | **80.2** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.0% Erkennungsrate (6771/8356 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.0% | 6771/8356 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.5% | 6472/8356 |
| 6 | Kaspersky | 75.2% | 6282/8355 |
| 7 | Ad-Aware | 75.0% | 3/4 |
| 8 | Google | 71.2% | 5949/8352 |
| 9 | Rising | 68.6% | 5731/8356 |
| 10 | Varist | 66.1% | 5519/8351 |
| 11 | Tencent | 65.2% | 5304/8130 |
| 12 | Avast | 64.7% | 5404/8352 |
| 13 | AVG | 64.7% | 5404/8351 |
| 14 | huorong | 61.2% | 5108/8347 |
| 15 | McAfeeD | 61.0% | 5093/8348 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 63 | 62.4% |
| 🪟 Windows | 23 | 22.8% |
| 📦 Archiv | 8 | 7.9% |
| ❓ Unbekannt | 6 | 5.9% |
| 📄 Dokument | 1 | 1.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 96 | 95.0% |
| MaaS-Loader | 2 | 2.0% |
| Phishing / E-Mail-Anhang | 1 | 1.0% |
| Trojanisierte Software | 1 | 1.0% |
| Drive-By / Exploit-Kit | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 73 | 72.3% |
| 2 | 🇭🇺 HU | 10 | 9.9% |
| 3 | 🇳🇱 NL | 4 | 4.0% |
| 4 | 🇺🇸 US | 4 | 4.0% |
| 5 | 🇨🇭 CH | 3 | 3.0% |
| 6 | 🇨🇿 CZ | 1 | 1.0% |
| 7 | 🌐 EG | 1 | 1.0% |
| 8 | 🇫🇷 FR | 1 | 1.0% |
| 9 | 🇸🇬 SG | 1 | 1.0% |
| 10 | 🇧🇷 BR | 1 | 1.0% |
| 11 | 🇺🇦 UA | 1 | 1.0% |
| 12 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 11 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 8 |
| Lateral Movement | 8 |
| Command and Control | 2 |
| Collection | 2 |
| Impact | 1 |

<details><summary>24b150ca55562f7de73a… – njrat | 🔴 KRITISCH 89.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>9ff500735708bd56563e… – njrat | 🔴 KRITISCH 89.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>f006321578c3159f4a74… – Mirai | 🔴 KRITISCH 84.3/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>580fc5cb5acfddaad270… – Mirai | 🔴 KRITISCH 83.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [d7d4f2c087c21fee7aa7…](https://bazaar.abuse.ch/sample/d7d4f2c087c21fee7aa7a626ee898fc7d0926f204525b7ad3e4a9a9b63fb3a65/)

- **Familie:** Prometei
- **Erkannt von:** 30 von 73 Engines (41.1%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Trojan.Linux.Prometei.118
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Trojan.Linux.Prometei.118`

**Erkennende Engines (30/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Trojan.Linux.Prometei.118` |
| Antiy-AVL | `Trojan[Backdoor]/Linux.Prometei` |
| Arcabit | `Trojan.Linux.Prometei.118` |
| Avast-Mobile | `ELF:Prometei-B [Trj]` |
| Avira | `TR/LINUX.Prometei.D` |
| BitDefender 🛡️ | `Trojan.Linux.Prometei.118` |
| CTX | `elf.trojan.prometei` |
| ClamAV | `Unix.Trojan.Prometei-10045459-0` |
| Cynet | `Malicious (score: 99)` |
| ESET-NOD32 | `Linux/Prometei.B trojan` |
| Elastic | `Linux.Hacktool.Flooder` |
| Emsisoft | `Trojan.Linux.Prometei.118 (B)` |
| F-Secure | `Trojan.TR/LINUX.Prometei.D` |
| Fortinet | `Linux/Prometei.B!tr` |
| GData | `Trojan.Linux.Prometei.118` |
| Google | `Detected` |
| Ikarus | `Trojan.Linux.Prometei` |
| Kaspersky | `HEUR:Backdoor.Linux.Prometei.a` |
| Kingsoft | `Linux.Backdoor.Prometei.a` |
| McAfeeD | `Trojan:Win/Prometei.P` |
| MicroWorld-eScan | `Trojan.Linux.Prometei.118` |
| Microsoft 🛡️ | `Trojan:Linux/CoinMiner.MK!MTB` |
| Rising | `Backdoor.Prometei/Linux!1.DBE7 (CLASSIC)` |
| SentinelOne | `Static AI - Malicious ELF` |
| Sophos | `Mal/Generic-S` |
| Tamiza | `Backdoor:Linux/CoinMiner.T1` |
| Tencent | `Backdoor.Linux.Prometei.c` |
| VIPRE | `Trojan.Linux.Prometei.118` |
| Varist | `E64/PrometeiS.C` |
| huorong | `Trojan/Prometei.c` |

### [d8d0a8eda6ae114dbeb1…](https://bazaar.abuse.ch/sample/d8d0a8eda6ae114dbeb188bf8ea5d694f88ee4623b684f444029d8b5813f8611/)

- **Familie:** Prometei
- **Erkannt von:** 34 von 73 Engines (46.6%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Trojan.Linux.Prometei.118
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Trojan.Linux.Prometei.118`

**Erkennende Engines (34/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Trojan.Linux.Prometei.118` |
| AVG | `ELF:Prometei-D [Trj]` |
| Antiy-AVL | `Trojan[Backdoor]/Linux.Prometei` |
| Arcabit | `Trojan.Linux.Prometei.118` |
| Avast | `ELF:Prometei-D [Trj]` |
| Avast-Mobile | `ELF:Prometei-B [Trj]` |
| Avira | `TR/LINUX.Prometei.D` |
| BitDefender 🛡️ | `Trojan.Linux.Prometei.118` |
| CTX | `elf.trojan.prometei` |
| ClamAV | `Unix.Trojan.Prometei-10045459-0` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.BackDoor.Prometei.12` |
| ESET-NOD32 | `Linux/Prometei.B trojan` |
| Elastic | `Linux.Hacktool.Flooder` |
| Emsisoft | `Trojan.Linux.Prometei.118 (B)` |
| F-Secure | `Trojan.TR/LINUX.Prometei.D` |
| Fortinet | `Linux/Prometei.B!tr` |
| GData | `Trojan.Linux.Prometei.118` |
| Google | `Detected` |
| Ikarus | `Trojan.Linux.Prometei` |
| Kaspersky | `HEUR:Backdoor.Linux.Prometei.a` |
| Kingsoft | `Linux.Backdoor.Prometei.a` |
| McAfeeD | `Trojan:Win/Prometei.P` |
| MicroWorld-eScan | `Trojan.Linux.Prometei.118` |
| Microsoft 🛡️ | `Trojan:Linux/CoinMiner.MK!MTB` |
| Rising | `Backdoor.Prometei/Linux!1.DBE7 (CLASSIC)` |
| SentinelOne | `Static AI - Malicious ELF` |
| Skyhigh | `Prometei!821D8DFC8F0E` |
| Sophos | `Mal/Generic-S` |
| Tamiza | `Backdoor:Linux/CoinMiner.T1` |
| Tencent | `Backdoor.Linux.Prometei.c` |
| VIPRE | `Trojan.Linux.Prometei.118` |
| Varist | `E64/PrometeiS.C` |
| huorong | `Trojan/Prometei.c` |

### [3ee7e35a48cc0df53a15…](https://bazaar.abuse.ch/sample/3ee7e35a48cc0df53a1551570221b976cbd25dd4dddaa13276495f11b9888de3/)

- **Familie:** Trojan.GenericKD.82588916
- **Erkannt von:** 7 von 73 Engines (9.6%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** Trojan.GenericKD.82588916
- **VT-Reputation:** 0
- **Microsoft Defender:** ✓ **JA** – `Trojan.GenericKD.82588916`

**Erkennende Engines (7/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Trojan.GenericKD.82588916` |
| Arcabit | `Trojan.Generic.D4EC34F4` |
| BitDefender 🛡️ | `Trojan.GenericKD.82588916` |
| CTX | `dll.trojan.generic` |
| Emsisoft | `Trojan.GenericKD.82588916 (B)` |
| GData | `Trojan.GenericKD.82588916` |
| MicroWorld-eScan | `Trojan.GenericKD.82588916` |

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

- **elf** (43×)
- **sh** (19×)
- **exe** (12×)
- **Prometei** (12×)
- **CoinMiner** (10×)
- **Mirai** (7×)
- **VisionBot** (7×)
- **honeypot** (6×)
- **bat** (4×)
- **VShell** (4×)
- **Torii** (3×)
- **WARDENStealer** (3×)
- **hta** (3×)
- **iso** (2×)
- **downloader.mirai** (2×)

## Änderungen – 24h-Vergleich

- ↓ **unbekannt** -19 (63→44)
- ↑ **Prometei** +6 (6→12)
- neu: **CoinMiner** (10)
- ↓ **Mirai** -11 (18→7)
- ↑ **VisionBot** +1 (6→7)
- neu: **VShell** (3)
- neu: **WARDENStealer** (3)
- neu: **njrat** (2)
- neu: **Pony** (1)
- neu: **Loki** (1)

## Änderungen – 7d-Vergleich

- ↓ **unbekannt** -9 (53→44)
- ↑ **Prometei** +7 (5→12)
- ↑ **CoinMiner** +9 (1→10)
- ↓ **Mirai** -20 (27→7)
- ↓ **VisionBot** -2 (9→7)
- neu: **VShell** (3)
- neu: **WARDENStealer** (3)
- neu: **njrat** (2)
- neu: **Pony** (1)
- neu: **Loki** (1)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 1.814 MB |
| σ Dateigröße | 3.848 MB |
| Ø Risiko-Score | 48.0/100 |
| Ø Klassifikations-Konfidenz | 48.1% |
| Samples mit VT | 4/101 |
| Samples mit MITRE | 11/101 |
| Eindeutige Familien | 21 |
| Eindeutige Tags | 62 |
| Unbekannte Familien | 26 (25.7%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 12:03 | [b2a474dd1d96…](https://bazaar.abuse.ch/sample/b2a474dd1d96cfa1a34f60aad67495a90d2d61b51b0cd0512b245639de1f55d9/) | `xls` | unbekannt | 39.0 | – | – | 🇩🇪DE |
| 12:02 | [e0ce6e845dda…](https://bazaar.abuse.ch/sample/e0ce6e845dda5b1e9969039c54b3e7119e3b9a7a917fc6ef9af8c229ed87e354/) | `bat` | unbekannt | 38.9 | – | – | 🇩🇪DE |
| 11:56 | [5964cf420e68…](https://bazaar.abuse.ch/sample/5964cf420e680e18d62535e66647d781f63b79564be7e48611a0aadac9187abc/) | `iso` | unbekannt | 32.5 | – | – | 🌐HU |
| 11:53 | [4d73a218c7b3…](https://bazaar.abuse.ch/sample/4d73a218c7b31795f15cf4da471d6d8f37055ffb7117bc4bd8a5d635cf19f037/) | `iso` | unbekannt | 32.4 | – | – | 🌐HU |
| 11:53 | [bad4a45afb64…](https://bazaar.abuse.ch/sample/bad4a45afb64bcc0c3b0c2cd3ea28dc1bae4ab8c29175dee040208e78a469860/) | `elf` | unbekannt | 74.8 | – | – | 🌐CH |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 18.12.2026 12:13 UTC*