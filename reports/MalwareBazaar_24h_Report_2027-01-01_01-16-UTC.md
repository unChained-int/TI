# MalwareBazaar – 01.01.2027 01:16 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `0cedfa83d196e95c42e7…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **75** |
| Höchster Score | **89.0/100** – 8bb43032017f06d0… |
| Häufigste Familie | **unbekannt** (62x) |
| Häufigster Typ | **elf** (39x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 3 Samples |
| MITRE gemappt | 39 Samples |
| Ø Dateigröße | 8.02 MB (σ=16.03) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 39 | 38.6%  ███████ |
| `apk` | 25 | 24.8%  ████ |
| `macho` | 16 | 15.8%  ███ |
| `zip` | 12 | 11.9%  ██ |
| `exe` | 9 | 8.9%  █ |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 62 | 61.4% |
| 2 | Mirai | 33 | 32.7% |
| 3 | SideLoadMiner | 2 | 2.0% |
| 4 | Dakkatoni | 1 | 1.0% |
| 5 | njrat | 1 | 1.0% |
| 6 | CoinMiner | 1 | 1.0% |
| 7 | RevStealer | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Botnet/IoT | 47 | 46.5% | 89% |
| RAT | 26 | 25.7% | 76% |
| Loader | 16 | 15.8% | 75% |
| Windows-Malware | 5 | 5.0% | 35% |
| Linux-Malware | 4 | 4.0% | 45% |
| Cryptominer | 3 | 3.0% | 75% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 75 | 74.3% |
| 🟠 HOCH | 17 | 16.8% |
| 🟡 MITTEL | 9 | 8.9% |
| 🟢 NIEDRIG | 0 | 0.0% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [8bb43032017f06…](https://bazaar.abuse.ch/sample/8bb43032017f06d02e2c4e3d4cac2935d77fccf98770a1613110d2dcfef2bf76/) | njrat | RAT | **89.0** | 🔴 KRITISCH | – | – | ? |
| [420a95537315a1…](https://bazaar.abuse.ch/sample/420a95537315a1983eabcbc68818652b98f944cde0d7d91c394e16793426a11f/) | Mirai | Botnet/IoT | **84.5** | 🔴 KRITISCH | – | – | ? |
| [3a41b7742ce3ea…](https://bazaar.abuse.ch/sample/3a41b7742ce3eaacb158ed3980b03f70f97acf4a9eeb2bb4413f78295461324e/) | Mirai | Botnet/IoT | **84.5** | 🔴 KRITISCH | – | – | ? |
| [2810651bd0c99b…](https://bazaar.abuse.ch/sample/2810651bd0c99b1419f80e7b33fc7e553507a35753606ea98086646b6ed0d7ac/) | Mirai | Botnet/IoT | **84.5** | 🔴 KRITISCH | – | – | ? |
| [1f554ef2b62bf2…](https://bazaar.abuse.ch/sample/1f554ef2b62bf26d674f455423e79cfb73da3aa943fd73a12505a4917ac6334b/) | Mirai | Botnet/IoT | **84.5** | 🔴 KRITISCH | – | – | ? |
| [e669b9855598d8…](https://bazaar.abuse.ch/sample/e669b9855598d81c7152ba4514a01a63e788a52d2a3033f8f8ffd1ceeb5120c5/) | Mirai | Botnet/IoT | **84.3** | 🔴 KRITISCH | – | – | ? |
| [50007637175f14…](https://bazaar.abuse.ch/sample/50007637175f14dd708667bbafeb2a9f74ef64c464a1e6ec8204ff743047c2b9/) | Mirai | Botnet/IoT | **84.3** | 🔴 KRITISCH | – | – | ? |
| [d4e1129c494077…](https://bazaar.abuse.ch/sample/d4e1129c49407723b6afbfb9c148c2b06af0903204c1b92a2804fd3d5cd4ef7e/) | Mirai | Botnet/IoT | **84.3** | 🔴 KRITISCH | – | – | ? |
| [d613f2fed3e7d0…](https://bazaar.abuse.ch/sample/d613f2fed3e7d0cf7473dc7ede96bfa88b58d8575680c3e47ac1a774799025cf/) | Mirai | Botnet/IoT | **84.3** | 🔴 KRITISCH | – | – | ? |
| [969569cf981cbf…](https://bazaar.abuse.ch/sample/969569cf981cbfaa1e8c68c363b4750cdd53c66bbab3854b420e1a3513465adc/) | Mirai | Botnet/IoT | **84.3** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 80.9% Erkennungsrate (6927/8559 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 80.9% | 6927/8559 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.4% | 6623/8559 |
| 6 | Ad-Aware | 75.0% | 3/4 |
| 7 | Kaspersky | 74.6% | 6388/8558 |
| 8 | Google | 71.3% | 6101/8555 |
| 9 | Tamiza | 69.5% | 180/259 |
| 10 | Rising | 68.6% | 5871/8559 |
| 11 | Varist | 65.9% | 5638/8554 |
| 12 | Tencent | 64.9% | 5409/8333 |
| 13 | Avast | 64.7% | 5533/8555 |
| 14 | AVG | 64.7% | 5533/8554 |
| 15 | huorong | 61.2% | 5229/8550 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 51 | 50.5% |
| 🤖 Android | 25 | 24.8% |
| 🍎 macOS | 16 | 15.8% |
| 🪟 Windows | 9 | 8.9% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 48 | 47.5% |
| APK-Sideloading | 25 | 24.8% |
| MaaS-Loader | 16 | 15.8% |
| Drive-By / Exploit-Kit | 12 | 11.9% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇺🇸 US | 61 | 60.4% |
| 2 | 🇨🇭 CH | 15 | 14.9% |
| 3 | 🇩🇪 DE | 15 | 14.9% |
| 4 | 🇳🇱 NL | 9 | 8.9% |
| 5 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 39 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 35 |
| Lateral Movement | 35 |
| Collection | 4 |
| Credential Access | 3 |
| Exfiltration | 3 |
| Command and Control | 1 |

<details><summary>8bb43032017f06d02e2c… – njrat | 🔴 KRITISCH 89.0/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>420a95537315a1983eab… – Mirai | 🔴 KRITISCH 84.5/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>3a41b7742ce3eaacb158… – Mirai | 🔴 KRITISCH 84.5/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>2810651bd0c99b1419f8… – Mirai | 🔴 KRITISCH 84.5/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>1f554ef2b62bf26d674f… – Mirai | 🔴 KRITISCH 84.5/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [f14da13d04cc694590e7…](https://bazaar.abuse.ch/sample/f14da13d04cc694590e7fab754d1426e50bc02f4a05c2d346dfb5cfefd2a8f34/)

- **Familie:** Mirai
- **Erkannt von:** 24 von 74 Engines (32.4%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Possible_MIRAI.SMLBRA52
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (24/74):**

| Engine | Erkannter Name |
|--------|----------------|
| Antiy-AVL | `Trojan[Backdoor]/Linux.Mirai` |
| Avira | `EXP/ELF.Mirai.W` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.Mirai.9829` |
| ESET-NOD32 | `Linux/Mirai_AGen.AJI trojan` |
| Elastic | `Linux.Generic.Threat` |
| F-Secure | `Exploit.EXP/ELF.Mirai.W` |
| Fortinet | `ELF/Gafgyt.WN!tr` |
| Google | `Detected` |
| Ikarus | `Linux.Bot` |
| Kaspersky | `HEUR:Backdoor.Linux.Gafgyt.fz` |
| McAfeeD | `Trojan:Linux/Mirai.EQQ` |
| Microsoft 🛡️ | `Backdoor:Linux/Mirai.HL!MTB` |
| Rising | `Backdoor.Mirai/Linux!1.11724 (CLASSIC)` |
| Sangfor | `Suspicious.Linux.Save.a` |
| SentinelOne | `Static AI - Malicious ELF` |
| Sophos | `Linux/DDoS-BI` |
| Tamiza | `Backdoor:Linux/VPNFilter.B` |
| Tencent | `Backdoor.Linux.Mirai.ckh` |
| TrendMicro | `Possible_MIRAI.SMLBRA52` |
| TrendMicro-HouseCall | `Possible_MIRAI.SMLBRA52` |
| Varist | `E32/Mirai.DM.gen!Eldorado` |
| ZoneAlarm | `Linux/DDoS-BI` |
| huorong | `TrojanDownloader/Linux.Mirai.cd` |

### [15e955005c881324f62f…](https://bazaar.abuse.ch/sample/15e955005c881324f62f5e1fdfa8bd7084c63d195b46a1e3df1de7019f6a1d91/)

- **Familie:** SideLoadMiner
- **Erkannt von:** 42 von 74 Engines (56.8%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Trojan.Generic.41242359
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Trojan.Generic.41242359`

**Erkennende Engines (42/74):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Trojan.Generic.41242359` |
| AVG | `Win64:MalwareX-gen [Expl]` |
| AhnLab-V3 | `Trojan/Win.MalwareX-gen.R814008` |
| Antiy-AVL | `Trojan[Exploit]/Win32.BypassUAC` |
| Arcabit | `Trojan.Generic.D2754EF7` |
| Avast | `Win64:MalwareX-gen [Expl]` |
| Avira | `EXP/W64.MalwareX` |
| BitDefender 🛡️ | `Trojan.Generic.41242359` |
| CTX | `exe.trojan.generic` |
| CrowdStrike | `win/malicious_confidence_100% (D)` |
| Cylance | `Unsafe` |
| DrWeb | `Trojan.Siggen37.32807` |
| ESET-NOD32 | `Win64/GenKryptik.HXEW trojan` |
| Elastic | `malicious (high confidence)` |
| Emsisoft | `Trojan.Generic.41242359 (B)` |
| F-Secure | `Exploit.EXP/W64.MalwareX` |
| GData | `Trojan.Generic.41242359` |
| Google | `Detected` |
| Gridinsoft | `Trojan.Win64.Downloader.oa!s1` |
| Ikarus | `Trojan.Win64.Agent` |
| K7AntiVirus | `Exploit ( 005cee711 )` |
| K7GW | `Exploit ( 005cee711 )` |
| Kaspersky | `HEUR:Exploit.Win32.BypassUAC.b` |
| Malwarebytes | `RiskWare.CoinMiner` |
| McAfeeD | `ti!15E955005C88` |
| MicroWorld-eScan | `Trojan.Generic.41242359` |
| Microsoft 🛡️ | `Trojan:Win32/BypassUAC!atmn` |
| NANO-Antivirus | `Exploit.Win64.BypassUAC.llgnfc` |
| Rising | `Exploit.BypassUAC!8.87F5 (TFE:5:xxdv445cPpH)` |
| SUPERAntiSpyware | `Trojan.Agent/Generic` |
| SentinelOne | `Static AI - Malicious PE` |
| Symantec | `ML.Attribute.HighConfidence` |
| Tamiza | `ML:Win64/Generic.T5` |
| Tencent | `Trojan.Win64.UACBypass.16008931` |
| TrendMicro-HouseCall | `TROJ_GEN.R032H01LU26` |
| VBA32 | `Exploit.BypassUAC` |
| VIPRE | `Trojan.Generic.41242359` |
| Varist | `W64/Agent.NRR.gen!Eldorado` |
| VirIT | `Trojan.Win64.Agent.IZQ` |
| Webroot | `Win.Trojan.Gen` |
| Yandex | `Trojan.GenKryptik!OtUEz/GiuP0` |
| huorong | `Trojan/CoinMiner.md` |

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
- **apk** (25×)
- **TAJAPPS** (25×)
- **Mirai** (23×)
- **GhostBatRAT** (17×)
- **ClickFix** (16×)
- **Foxveil** (16×)
- **loader** (16×)
- **Mach-O** (16×)
- **macho** (16×)
- **macOS** (16×)
- **cowrie** (15×)
- **honeypot** (15×)
- **ssh** (15×)
- **signed** (13×)

## Änderungen – 24h-Vergleich

- ↑ **unbekannt** +5 (57→62)
- ↑ **Mirai** +3 (30→33)
- neu: **SideLoadMiner** (2)
- neu: **Dakkatoni** (1)
- ↓ **njrat** -6 (7→1)
- weg: **Prometei** (war 3)

## Änderungen – 7d-Vergleich

- ↑ **unbekannt** +11 (51→62)
- ↓ **Mirai** -3 (36→33)
- neu: **SideLoadMiner** (2)
- neu: **Dakkatoni** (1)
- ↓ **njrat** -1 (2→1)
- neu: **RevStealer** (1)
- weg: **Prometei** (war 4)
- weg: **Snowlight** (war 2)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 8.018 MB |
| σ Dateigröße | 16.027 MB |
| Ø Risiko-Score | 76.2/100 |
| Ø Klassifikations-Konfidenz | 78.6% |
| Samples mit VT | 3/101 |
| Samples mit MITRE | 39/101 |
| Eindeutige Familien | 7 |
| Eindeutige Tags | 35 |
| Unbekannte Familien | 0 (0.0%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 01:14 | [fc6f99a818a8…](https://bazaar.abuse.ch/sample/fc6f99a818a84e9f84001e13787dacd8836d67113e70f3f6f838af0d00de9f5e/) | `elf` | unbekannt | 43.3 | – | – | 🇺🇸US |
| 01:14 | [cd5e68112d65…](https://bazaar.abuse.ch/sample/cd5e68112d65a0a2d9b20803de2ad272f91562626f6cc4564bdb655b4e079900/) | `elf` | unbekannt | 43.3 | – | – | 🇺🇸US |
| 01:14 | [97b37bd002a7…](https://bazaar.abuse.ch/sample/97b37bd002a7eb48a09721fc425b32aaf91bdbd2fc950ef8e898bf9bfd027c93/) | `elf` | unbekannt | 76.0 | – | – | 🇺🇸US |
| 01:14 | [741606a7f1f7…](https://bazaar.abuse.ch/sample/741606a7f1f71e9df3dee320005fb3f65630d66f41f5ac6c72bc0a5b21e068ec/) | `elf` | unbekannt | 43.3 | – | – | 🇺🇸US |
| 01:14 | [63fc5b120b5c…](https://bazaar.abuse.ch/sample/63fc5b120b5c773b0c90b8c49edbff4877065ce2412f7b534a8b052fadc8f1a9/) | `elf` | unbekannt | 43.3 | – | – | 🇺🇸US |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 01.01.2027 01:16 UTC*