# MalwareBazaar – 17.12.2026 12:37 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `9052573ef6bc5a1d9b49…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **7** |
| Höchster Score | **87.1/100** – 950539e79847f2d0… |
| Häufigste Familie | **unbekannt** (93x) |
| Häufigster Typ | **macho** (74x) |
| Hauptplattform | **macOS** |
| VT-angereichert | 3 Samples |
| MITRE gemappt | 20 Samples |
| Ø Dateigröße | 7.92 MB (σ=19.69) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `macho` | 74 | 73.3%  ██████████████ |
| `exe` | 15 | 14.9%  ██ |
| `elf` | 9 | 8.9%  █ |
| `zip` | 2 | 2.0%   |
| `lnk` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 93 | 92.1% |
| 2 | Mirai | 6 | 5.9% |
| 3 | ml | 1 | 1.0% |
| 4 | Tofsee | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Andere / Unbekannt | 77 | 76.2% | 20% |
| Windows-Malware | 13 | 12.9% | 35% |
| Botnet/IoT | 6 | 5.9% | 95% |
| Linux-Malware | 3 | 3.0% | 45% |
| Trojaner | 2 | 2.0% | 65% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 7 | 6.9% |
| 🟠 HOCH | 1 | 1.0% |
| 🟡 MITTEL | 16 | 15.8% |
| 🟢 NIEDRIG | 77 | 76.2% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [950539e79847f2…](https://bazaar.abuse.ch/sample/950539e79847f2d04c482c11d498644c0424ed5b007faf598c13b56895287124/) | Mirai | Botnet/IoT | **87.1** | 🔴 KRITISCH | 5.5% | ⚠️ KAUM ERKANNT | ✗ |
| [485d476875d267…](https://bazaar.abuse.ch/sample/485d476875d2672d221684b85297adda7623782e15f5a6f05f36c66ce34c3981/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [688317d256185e…](https://bazaar.abuse.ch/sample/688317d256185e4ef016371129f08586077aa11ec1f109751aa3153751d3b46b/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [0966a7b5eaa48d…](https://bazaar.abuse.ch/sample/0966a7b5eaa48d97cfbda1deecc026f0f13de101000dbedcb72d9df73ecbd08b/) | Mirai | Botnet/IoT | **84.3** | 🔴 KRITISCH | – | – | ? |
| [155b4fdb24a10e…](https://bazaar.abuse.ch/sample/155b4fdb24a10e2cdfe1c1b880aed1320c2ed60ba899f906c2367fb3151631b0/) | Mirai | Botnet/IoT | **84.3** | 🔴 KRITISCH | – | – | ? |
| [10e59b021b21ee…](https://bazaar.abuse.ch/sample/10e59b021b21ee5befef4d471dee0cc28ec1b7b108894b244f6bea2154a9786b/) | Mirai | Botnet/IoT | **84.3** | 🔴 KRITISCH | – | – | ? |
| [2b0dc7caf4a3fa…](https://bazaar.abuse.ch/sample/2b0dc7caf4a3fa39cd2b2486fcb4f95c8cdb60c4678affceb251955dc0044271/) | ml | Trojaner | **79.7** | 🔴 KRITISCH | 21.9% | 🟡 SCHWACH ERKANNT | ✗ |
| [9052573ef6bc5a…](https://bazaar.abuse.ch/sample/9052573ef6bc5a1d9b490ba350e6cc778e4b8e82507745437d68ce11fa237fba/) ⭐ | Tofsee | Trojaner | **71.1** | 🟠 HOCH | 21.9% | 🟡 SCHWACH ERKANNT | ✗ |
| [a5d1511d05ac1c…](https://bazaar.abuse.ch/sample/a5d1511d05ac1c84b2203521e9110aa491ac1c23f49031bde632e246f9647ba1/) | unbekannt | Linux-Malware | **43.1** | 🟡 MITTEL | – | – | ? |
| [07d10611134d04…](https://bazaar.abuse.ch/sample/07d10611134d0486c5e569485e8efc5044118bdb0a355b49e2dd476c3024c67e/) | unbekannt | Linux-Malware | **43.1** | 🟡 MITTEL | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.0% Erkennungsrate (6758/8339 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.0% | 6758/8339 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.5% | 6459/8339 |
| 6 | Kaspersky | 75.2% | 6272/8338 |
| 7 | Ad-Aware | 75.0% | 3/4 |
| 8 | Google | 71.2% | 5936/8335 |
| 9 | Rising | 68.6% | 5717/8339 |
| 10 | Varist | 66.1% | 5505/8334 |
| 11 | Tencent | 65.3% | 5294/8113 |
| 12 | Avast | 64.8% | 5397/8335 |
| 13 | AVG | 64.8% | 5397/8334 |
| 14 | huorong | 61.2% | 5099/8330 |
| 15 | McAfeeD | 61.0% | 5083/8331 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🍎 macOS | 74 | 73.3% |
| 🪟 Windows | 16 | 15.8% |
| 🐧 Linux | 10 | 9.9% |
| 📦 Archiv | 1 | 1.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 101 | 100.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇺🇸 US | 74 | 73.3% |
| 2 | 🇨🇭 CH | 15 | 14.9% |
| 3 | 🇩🇪 DE | 9 | 8.9% |
| 4 | 🇭🇺 HU | 2 | 2.0% |
| 5 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 20 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Credential Access | 14 |
| Collection | 14 |
| Exfiltration | 14 |
| Initial Access | 6 |
| Lateral Movement | 6 |

<details><summary>950539e79847f2d04c48… – Mirai | 🔴 KRITISCH 87.1/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>485d476875d2672d2216… – Mirai | 🔴 KRITISCH 84.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>688317d256185e4ef016… – Mirai | 🔴 KRITISCH 84.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>0966a7b5eaa48d97cfbd… – Mirai | 🔴 KRITISCH 84.3/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>155b4fdb24a10e2cdfe1… – Mirai | 🔴 KRITISCH 84.3/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [2b0dc7caf4a3fa39cd2b…](https://bazaar.abuse.ch/sample/2b0dc7caf4a3fa39cd2b2486fcb4f95c8cdb60c4678affceb251955dc0044271/)

- **Familie:** ml
- **Erkannt von:** 16 von 73 Engines (21.9%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** generic.ml
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (16/73):**

| Engine | Erkannter Name |
|--------|----------------|
| Avira | `TR/W64.Evo` |
| DeepInstinct | `MALICIOUS` |
| ESET-NOD32 | `WinGo/Kryptik.AKT trojan` |
| F-Secure | `Trojan.TR/W64.Evo` |
| GData | `Win64.Trojan.Agent.JU3FKQ` |
| Google | `Detected` |
| Ikarus | `Trojan.WinGo.Krypt` |
| McAfeeD | `Trojan:Win/Wingo.EBI` |
| Paloalto | `generic.ml` |
| Rising | `Trojan.Kryptik!8.8 (CLOUD)` |
| SentinelOne | `Static AI - Suspicious PE` |
| Sophos | `Mal/Generic-S` |
| Tamiza | `ML:Win64/Generic.T5` |
| Varist | `W64/WinGo.J.gen!Eldorado` |
| Webroot | `Win.Trojan.Gen` |
| alibabacloud | `Trojan:Multi/Kryptik.AHB` |

### [950539e79847f2d04c48…](https://bazaar.abuse.ch/sample/950539e79847f2d04c482c11d498644c0424ed5b007faf598c13b56895287124/)

- **Familie:** Mirai
- **Erkannt von:** 4 von 73 Engines (5.5%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** ELF:MiraiDownloader-SG [Drp]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (4/73):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:MiraiDownloader-SG [Drp]` |
| Avast | `ELF:MiraiDownloader-SG [Drp]` |
| ClamAV | `Unix.Downloader.Mirai-9789591-0` |
| Tencent | `Trojan.Linux.Downloader.blc` |

### [9052573ef6bc5a1d9b49…](https://bazaar.abuse.ch/sample/9052573ef6bc5a1d9b490ba350e6cc778e4b8e82507745437d68ce11fa237fba/) ⭐ **WOCHEN-SAMPLE**

- **Familie:** Tofsee
- **Erkannt von:** 16 von 73 Engines (21.9%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** malicious (high confidence)
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (16/73):**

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
| McAfeeD | `ti!9052573EF6BC` |
| Microsoft 🛡️ | `Trojan:Win32/Ravartar!rfn` |
| Rising | `Trojan.Undefined!8.1327C (CLOUD)` |
| Sangfor | `Trojan.Win32.Agent.Vxr9` |
| Sophos | `Mal/Generic-S` |
| Varist | `W32/ABTrojan.WEWW-7724` |
| alibabacloud | `Trojan:Win/Generik.NWXA!PC` |


## Top Tags

- **AMOS** (74×)
- **macho** (74×)
- **exe** (14×)
- **Vidar** (14×)
- **elf** (10×)
- **Mirai** (6×)
- **signed** (3×)
- **zip** (2×)
- **telnet** (1×)
- **lnk** (1×)

## Änderungen – 24h-Vergleich

- ↑ **unbekannt** +29 (64→93)
- ↓ **Mirai** -3 (9→6)
- neu: **ml** (1)
- weg: **VisionBot** (war 19)
- weg: **Prometei** (war 3)

## Änderungen – 7d-Vergleich

- ↑ **unbekannt** +47 (46→93)
- ↓ **Mirai** -26 (32→6)
- neu: **ml** (1)
- neu: **Tofsee** (1)
- weg: **Prometei** (war 5)
- weg: **VisionBot** (war 9)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 7.916 MB |
| σ Dateigröße | 19.690 MB |
| Ø Risiko-Score | 37.6/100 |
| Ø Klassifikations-Konfidenz | 28.0% |
| Samples mit VT | 3/101 |
| Samples mit MITRE | 20/101 |
| Eindeutige Familien | 4 |
| Eindeutige Tags | 10 |
| Unbekannte Familien | 77 (76.2%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 12:31 | [440846edfcfa…](https://bazaar.abuse.ch/sample/440846edfcfacfb2c925186e8cc3869a8b47c9f557e1a0d77a8081a02c4f8ed4/) | `macho` | unbekannt | 32.6 | – | – | 🇺🇸US |
| 12:31 | [66f3948c6177…](https://bazaar.abuse.ch/sample/66f3948c6177d76537aa394135e146c05ecd16bc1e98bfb09e83b1bd60018a6c/) | `macho` | unbekannt | 32.6 | – | – | 🇺🇸US |
| 12:30 | [88db8ae00005…](https://bazaar.abuse.ch/sample/88db8ae0000550e458632785798d0a32b5e8d669efc5924973efa33b67d271db/) | `macho` | unbekannt | 32.6 | – | – | 🇺🇸US |
| 12:30 | [7350be18e2f7…](https://bazaar.abuse.ch/sample/7350be18e2f70ff9588edb1580ec7ccdbc827945b5bd62f406be28f6fab99ddf/) | `macho` | unbekannt | 32.6 | – | – | 🇺🇸US |
| 12:30 | [a92f1b6affb4…](https://bazaar.abuse.ch/sample/a92f1b6affb480551fe09a5235684e12e9bfa0fde4d52cd4085087ab992bd1d3/) | `macho` | unbekannt | 32.6 | – | – | 🇺🇸US |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 17.12.2026 12:37 UTC*