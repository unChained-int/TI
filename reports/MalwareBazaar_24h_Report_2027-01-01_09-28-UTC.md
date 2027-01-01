# MalwareBazaar – 01.01.2027 09:28 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `0cedfa83d196e95c42e7…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **24** |
| Höchster Score | **86.2/100** – 55476c5f228c40f8… |
| Häufigste Familie | **unbekannt** (67x) |
| Häufigster Typ | **elf** (69x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 3 Samples |
| MITRE gemappt | 17 Samples |
| Ø Dateigröße | 10.22 MB (σ=20.13) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 69 | 68.3%  █████████████ |
| `apk` | 12 | 11.9%  ██ |
| `sh` | 9 | 8.9%  █ |
| `exe` | 6 | 5.9%  █ |
| `hta` | 2 | 2.0%   |
| `macho` | 1 | 1.0%   |
| `dll` | 1 | 1.0%   |
| `vbs` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 67 | 66.3% |
| 2 | Mirai | 12 | 11.9% |
| 3 | Prometei | 8 | 7.9% |
| 4 | VShell | 5 | 5.0% |
| 5 | GhostBatRAT | 3 | 3.0% |
| 6 | CoinMiner | 2 | 2.0% |
| 7 | Downloader-FCSM!9F8E466B32C6 | 1 | 1.0% |
| 8 | RatHat | 1 | 1.0% |
| 9 | Ladvix | 1 | 1.0% |
| 10 | RevStealer | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Linux-Malware | 56 | 55.4% | 45% |
| Botnet/IoT | 12 | 11.9% | 95% |
| RAT | 11 | 10.9% | 75% |
| Andere / Unbekannt | 10 | 9.9% | 20% |
| Windows-Malware | 6 | 5.9% | 35% |
| Skript/Dropper | 3 | 3.0% | 35% |
| Loader | 1 | 1.0% | 65% |
| Trojaner | 1 | 1.0% | 75% |
| Android-Malware | 1 | 1.0% | 45% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 24 | 23.8% |
| 🟠 HOCH | 1 | 1.0% |
| 🟡 MITTEL | 66 | 65.3% |
| 🟢 NIEDRIG | 10 | 9.9% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [55476c5f228c40…](https://bazaar.abuse.ch/sample/55476c5f228c40f821a6c68d12728efbd76f444d0e182b29b17f30d56010f132/) | Mirai | Botnet/IoT | **86.2** | 🔴 KRITISCH | 5.4% | ⚠️ KAUM ERKANNT | ✗ |
| [4e283a3ebccde6…](https://bazaar.abuse.ch/sample/4e283a3ebccde60aac32eef485605641f76f3ad4d9d288e73639fc08752b625a/) | Mirai | Botnet/IoT | **84.0** | 🔴 KRITISCH | – | – | ? |
| [b6c2d4ee5a8758…](https://bazaar.abuse.ch/sample/b6c2d4ee5a8758a6b8b2e79ca0a11f863ab52234131a4670d10328d7940c04e9/) | Mirai | Botnet/IoT | **83.7** | 🔴 KRITISCH | – | – | ? |
| [9053ab56c73144…](https://bazaar.abuse.ch/sample/9053ab56c73144d36a84fcee2e75d7e68836cc01dc7994c991c5e293b19bebd8/) | Mirai | Botnet/IoT | **83.7** | 🔴 KRITISCH | – | – | ? |
| [7c1e1410db0827…](https://bazaar.abuse.ch/sample/7c1e1410db0827ff07f80c7fb66f0a281f1ebbf09586bb172d5589e08f159e31/) | Mirai | Botnet/IoT | **83.7** | 🔴 KRITISCH | – | – | ? |
| [6329aa125210dc…](https://bazaar.abuse.ch/sample/6329aa125210dc09c24ed35bec3673b8a54322fc136838e3b36eebddcb33c694/) | unbekannt | Trojaner | **83.6** | 🔴 KRITISCH | – | – | ? |
| [3eeb0228cc39c1…](https://bazaar.abuse.ch/sample/3eeb0228cc39c1448ef3b872a02d27a396b6a144540c87e70a5a405feb1d1065/) | Mirai | Botnet/IoT | **83.5** | 🔴 KRITISCH | – | – | ? |
| [7d5d2c081a2af7…](https://bazaar.abuse.ch/sample/7d5d2c081a2af72ac97e03503bc5f708afa188ba67063f3674b4bc8005bf44ca/) | Mirai | Botnet/IoT | **83.5** | 🔴 KRITISCH | – | – | ? |
| [21b84caee4af82…](https://bazaar.abuse.ch/sample/21b84caee4af827460bde8e6ec2d1c92ac4ed4a318d9de91f7da8cf099baed8f/) | Mirai | Botnet/IoT | **83.5** | 🔴 KRITISCH | – | – | ? |
| [b7ce8bf502bada…](https://bazaar.abuse.ch/sample/b7ce8bf502badae2a8bea575c44e5d3b65e60ea0c4815dc361a05ae2bba75be9/) | Mirai | Botnet/IoT | **83.5** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 80.9% Erkennungsrate (6929/8562 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 80.9% | 6929/8562 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.4% | 6626/8562 |
| 6 | Ad-Aware | 75.0% | 3/4 |
| 7 | Kaspersky | 74.6% | 6389/8561 |
| 8 | Google | 71.3% | 6103/8558 |
| 9 | Tamiza | 69.5% | 182/262 |
| 10 | Rising | 68.6% | 5873/8562 |
| 11 | Varist | 65.9% | 5639/8557 |
| 12 | Tencent | 64.9% | 5410/8336 |
| 13 | Avast | 64.7% | 5535/8558 |
| 14 | AVG | 64.7% | 5535/8557 |
| 15 | huorong | 61.1% | 5230/8553 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 78 | 77.2% |
| 🤖 Android | 12 | 11.9% |
| 🪟 Windows | 10 | 9.9% |
| 🍎 macOS | 1 | 1.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 88 | 87.1% |
| APK-Sideloading | 12 | 11.9% |
| Exploit / N-Day | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 63 | 62.4% |
| 2 | 🇺🇸 US | 27 | 26.7% |
| 3 | 🇨🇭 CH | 5 | 5.0% |
| 4 | 🇳🇱 NL | 4 | 4.0% |
| 5 | 🌐 MY | 1 | 1.0% |
| 6 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 17 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 12 |
| Lateral Movement | 12 |
| Credential Access | 5 |
| Collection | 5 |
| Exfiltration | 5 |

<details><summary>55476c5f228c40f821a6… – Mirai | 🔴 KRITISCH 86.2/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>4e283a3ebccde60aac32… – Mirai | 🔴 KRITISCH 84.0/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>b6c2d4ee5a8758a6b8b2… – Mirai | 🔴 KRITISCH 83.7/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>9053ab56c73144d36a84… – Mirai | 🔴 KRITISCH 83.7/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>7c1e1410db0827ff07f8… – Mirai | 🔴 KRITISCH 83.7/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [1f40a11aa8d1c47e42a5…](https://bazaar.abuse.ch/sample/1f40a11aa8d1c47e42a577f3289bb4d1cb476957ceb2ece219ded32dd0f58074/)

- **Familie:** Downloader-FCSM!9F8E466B32C6
- **Erkannt von:** 28 von 73 Engines (38.4%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Downloader-FCSM!9F8E466B32C6
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (28/73):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:Downloader-BP [Trj]` |
| AhnLab-V3 | `Downloader/Linux.Agent` |
| Antiy-AVL | `Trojan/Linux.Multiverze` |
| Avast | `ELF:Downloader-BP [Trj]` |
| Avast-Mobile | `ELF:Downloader-BR [Drp]` |
| Avira | `TR/LINUX.Downloade.BP` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.DownLoader.2312` |
| ESET-NOD32 | `Linux/TrojanDownloader.Agent.IT trojan` |
| Elastic | `Linux.Generic.Threat` |
| F-Secure | `Trojan.TR/LINUX.Downloade.BP` |
| Fortinet | `ELF/Agent.IT!tr` |
| Google | `Detected` |
| Ikarus | `Trojan-Downloader.Linux.Agent` |
| Jiangmin | `Trojan.Linux.dws` |
| Kaspersky | `HEUR:Trojan.Linux.Agent.pm` |
| Microsoft 🛡️ | `Trojan:Linux/SAgnt.AI!MTB` |
| Rising | `Backdoor.VShell/Linux!1.13129 (CLASSIC)` |
| SentinelOne | `Static AI - Malicious ELF` |
| Skyhigh | `Downloader-FCSM!9F8E466B32C6` |
| Sophos | `Linux/Dldr-WW` |
| Tamiza | `Backdoor:Linux/VShell.T1` |
| Tencent | `Trojan.Linux.Downloader.cbh` |
| TrellixENS | `Downloader-FCSM!9F8E466B32C6` |
| Varist | `E32/Agent.BE.gen!Eldorado` |
| ZoneAlarm | `Linux/Dldr-WW` |
| alibabacloud | `Backdoor:Linux/Vshell.client.A` |
| huorong | `TrojanDownloader/Linux.Agent.ab!crit` |

### [55476c5f228c40f821a6…](https://bazaar.abuse.ch/sample/55476c5f228c40f821a6c68d12728efbd76f444d0e182b29b17f30d56010f132/)

- **Familie:** Mirai
- **Erkannt von:** 4 von 74 Engines (5.4%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** Trojan.ELF.Mirai.4!c
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (4/74):**

| Engine | Erkannter Name |
|--------|----------------|
| ESET-NOD32 | `Linux/Packed.Obfuscated.B suspicious application` |
| Lionic | `Trojan.ELF.Mirai.4!c` |
| Microsoft 🛡️ | `Trojan:Script/Wacatac.B!ml` |
| alibabacloud | `VirTool:Linux/Packed.Obfuscated.B` |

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

- **elf** (69×)
- **apk** (12×)
- **TAJAPPS** (12×)
- **signed** (11×)
- **Mirai** (11×)
- **vshell** (10×)
- **GhostBatRAT** (10×)
- **sh** (9×)
- **Prometei** (8×)
- **exe** (5×)
- **Vidar** (5×)
- **honeypot** (4×)
- **upx-dec** (4×)
- **cowrie** (3×)
- **ssh** (3×)

## Änderungen – 24h-Vergleich

- ↑ **unbekannt** +8 (59→67)
- ↓ **Mirai** -21 (33→12)
- ↑ **Prometei** +6 (2→8)
- neu: **VShell** (5)
- neu: **GhostBatRAT** (3)
- neu: **CoinMiner** (2)
- neu: **Downloader-FCSM!9F8E466B32C6** (1)
- neu: **RatHat** (1)
- neu: **Ladvix** (1)
- weg: **njrat** (war 2)

## Änderungen – 7d-Vergleich

- ↑ **unbekannt** +17 (50→67)
- ↓ **Mirai** -25 (37→12)
- ↑ **Prometei** +5 (3→8)
- neu: **VShell** (5)
- neu: **GhostBatRAT** (3)
- ↑ **CoinMiner** +1 (1→2)
- neu: **Downloader-FCSM!9F8E466B32C6** (1)
- neu: **RatHat** (1)
- neu: **Ladvix** (1)
- neu: **RevStealer** (1)
- weg: **njrat** (war 2)
- weg: **Snowlight** (war 2)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 10.219 MB |
| σ Dateigröße | 20.132 MB |
| Ø Risiko-Score | 50.9/100 |
| Ø Klassifikations-Konfidenz | 51.3% |
| Samples mit VT | 3/101 |
| Samples mit MITRE | 17/101 |
| Eindeutige Familien | 10 |
| Eindeutige Tags | 25 |
| Unbekannte Familien | 10 (9.9%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 09:23 | [e701aff6eb68…](https://bazaar.abuse.ch/sample/e701aff6eb682a3f032e9b5a2fdd1da88e423e8f6f85afefdc646ce577aa9fa6/) | `elf` | unbekannt | 43.3 | – | – | 🇺🇸US |
| 09:23 | [1f40a11aa8d1…](https://bazaar.abuse.ch/sample/1f40a11aa8d1c47e42a577f3289bb4d1cb476957ceb2ece219ded32dd0f58074/) | `elf` | Downloader-FCSM!9F8E46 | 69.3 | 38.4% | 🟡 SCHWACH ERKANNT | 🇺🇸US |
| 09:23 | [217166e63201…](https://bazaar.abuse.ch/sample/217166e6320117a7848503d56b678d816f709d7f2b644c5ccc68ebabe2c3b657/) | `macho` | unbekannt | 32.7 | – | – | 🇺🇸US |
| 09:23 | [596eb8c9af49…](https://bazaar.abuse.ch/sample/596eb8c9af49dc5b7bf8cd1eddd529bb20701f7539ccd7d2174884290a380be9/) | `elf` | unbekannt | 43.3 | – | – | 🇺🇸US |
| 09:23 | [6cd8dfec8804…](https://bazaar.abuse.ch/sample/6cd8dfec8804ab44e122223e1725c3540305b1209e70c2bc8975c6070dcf4604/) | `elf` | unbekannt | 43.3 | – | – | 🇺🇸US |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 01.01.2027 09:28 UTC*