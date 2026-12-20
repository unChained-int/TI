# MalwareBazaar – 20.12.2026 07:45 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `9052573ef6bc5a1d9b49…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **14** |
| Höchster Score | **94.7/100** – 2181a6107ce30f81… |
| Häufigste Familie | **unbekannt** (71x) |
| Häufigster Typ | **elf** (47x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 4 Samples |
| MITRE gemappt | 8 Samples |
| Ø Dateigröße | 4.17 MB (σ=9.95) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 47 | 46.5%  █████████ |
| `macho` | 22 | 21.8%  ████ |
| `exe` | 10 | 9.9%  █ |
| `sh` | 10 | 9.9%  █ |
| `ps1` | 3 | 3.0%   |
| `js` | 2 | 2.0%   |
| `iso` | 1 | 1.0%   |
| `zip` | 1 | 1.0%   |
| `au3` | 1 | 1.0%   |
| `jar` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 71 | 70.3% |
| 2 | VisionBot | 11 | 10.9% |
| 3 | Prometei | 6 | 5.9% |
| 4 | Hajime | 2 | 2.0% |
| 5 | Mirai | 2 | 2.0% |
| 6 | CoinMiner | 2 | 2.0% |
| 7 | ELF:Agent-EDA [Trj] | 1 | 1.0% |
| 8 | SalatStealer | 1 | 1.0% |
| 9 | Sliver | 1 | 1.0% |
| 10 | PythonStealer | 1 | 1.0% |
| 11 | Agent | 1 | 1.0% |
| 12 | WannaCry | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Linux-Malware | 36 | 35.6% | 45% |
| Loader | 16 | 15.8% | 75% |
| Andere / Unbekannt | 13 | 12.9% | 20% |
| Botnet/IoT | 8 | 7.9% | 80% |
| Cryptominer | 8 | 7.9% | 75% |
| Infostealer | 4 | 4.0% | 75% |
| Windows-Malware | 4 | 4.0% | 35% |
| RAT | 4 | 4.0% | 75% |
| Trojaner | 3 | 3.0% | 65% |
| Post-Exploitation | 1 | 1.0% | 95% |
| Backdoor | 1 | 1.0% | 65% |
| Skript/Dropper | 1 | 1.0% | 35% |
| Android-Malware | 1 | 1.0% | 45% |
| Ransomware | 1 | 1.0% | 95% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 14 | 13.9% |
| 🟠 HOCH | 32 | 31.7% |
| 🟡 MITTEL | 42 | 41.6% |
| 🟢 NIEDRIG | 13 | 12.9% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [2181a6107ce30f…](https://bazaar.abuse.ch/sample/2181a6107ce30f8108a7b332884721bccbf9e6fb9d1dd02a73401bce73a198d1/) | Sliver | Post-Exploitat | **94.7** | 🔴 KRITISCH | – | – | ? |
| [54418267547c0e…](https://bazaar.abuse.ch/sample/54418267547c0e48959569e7e6c994e10572a762a1878981e90b6199ffbc3958/) | WannaCry | Ransomware | **94.3** | 🔴 KRITISCH | – | – | ? |
| [d5c1b0ed72d883…](https://bazaar.abuse.ch/sample/d5c1b0ed72d8830ca1a3c42d49683581fc02068d90617bf9a378a3566c8f51a5/) | Mirai | Botnet/IoT | **82.8** | 🔴 KRITISCH | – | – | ? |
| [f95044f96bb35e…](https://bazaar.abuse.ch/sample/f95044f96bb35ed30fbf1f42a2ba0e70fc5a5153bd26e122244714ebc673567f/) | Agent | Backdoor | **82.8** | 🔴 KRITISCH | 4.1% | ⚠️ KAUM ERKANNT | ✗ |
| [cef03c890c1149…](https://bazaar.abuse.ch/sample/cef03c890c1149d177ebf0ef0a621b5e0b0bc18f12fdb976c099dfb0b66e31cd/) | SalatStealer | Infostealer | **81.9** | 🔴 KRITISCH | – | – | ? |
| [4bc504cdc73cd0…](https://bazaar.abuse.ch/sample/4bc504cdc73cd0d4bc3f48a7160851725317f8fb4be3e74e69a774610ff98a34/) | unbekannt | Infostealer | **81.8** | 🔴 KRITISCH | – | – | ? |
| [c9d463effee0a9…](https://bazaar.abuse.ch/sample/c9d463effee0a9b5fbdbf30d4225df4ff6d99f452dbf15ab5f699234c742b022/) | Mirai | Botnet/IoT | **81.7** | 🔴 KRITISCH | – | – | ? |
| [211b7a7507be19…](https://bazaar.abuse.ch/sample/211b7a7507be19512f3ad7a57d3f040572d07be4f5c48c113d60d352d2dc1d14/) | ELF:Agent-EDA [Trj] | Trojaner | **81.1** | 🔴 KRITISCH | 16.4% | 🟡 SCHWACH ERKANNT | ✗ |
| [14514ee4be9831…](https://bazaar.abuse.ch/sample/14514ee4be9831c4928a1a9e90a21b150936b9f14b0b16043b156c2dbae20991/) | PythonStealer | Infostealer | **81.1** | 🔴 KRITISCH | – | – | ? |
| [bdbf5d05c9b2b1…](https://bazaar.abuse.ch/sample/bdbf5d05c9b2b1778874725a3d0d81c6b88a6ed232f99243cbfedb6c8fc79fbd/) | unbekannt | Infostealer | **78.8** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.0% Erkennungsrate (6799/8393 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.0% | 6799/8393 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.5% | 6501/8393 |
| 6 | Kaspersky | 75.1% | 6300/8392 |
| 7 | Ad-Aware | 75.0% | 3/4 |
| 8 | Google | 71.2% | 5976/8389 |
| 9 | Rising | 68.6% | 5761/8393 |
| 10 | Varist | 66.1% | 5542/8388 |
| 11 | Tencent | 65.2% | 5322/8167 |
| 12 | Avast | 64.7% | 5427/8389 |
| 13 | AVG | 64.7% | 5427/8388 |
| 14 | Tamiza | 64.0% | 64/100 |
| 15 | huorong | 61.2% | 5127/8384 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 62 | 61.4% |
| 🍎 macOS | 22 | 21.8% |
| 🪟 Windows | 12 | 11.9% |
| 📦 Archiv | 2 | 2.0% |
| ❓ Unbekannt | 2 | 2.0% |
| 🤖 Android | 1 | 1.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 79 | 78.2% |
| MaaS-Loader | 16 | 15.8% |
| Drive-By / Exploit-Kit | 4 | 4.0% |
| APK-Sideloading | 1 | 1.0% |
| Exploit / N-Day | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇺🇸 US | 56 | 55.4% |
| 2 | 🇩🇪 DE | 28 | 27.7% |
| 3 | 🇫🇷 FR | 4 | 4.0% |
| 4 | 🇳🇱 NL | 4 | 4.0% |
| 5 | 🇷🇺 RU | 3 | 3.0% |
| 6 | 🌐 LT | 2 | 2.0% |
| 7 | 🇭🇺 HU | 2 | 2.0% |
| 8 | 🇯🇵 JP | 1 | 1.0% |
| 9 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 8 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Impact | 6 |
| Initial Access | 2 |
| Lateral Movement | 2 |

<details><summary>d5c1b0ed72d8830ca1a3… – Mirai | 🔴 KRITISCH 82.8/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [211b7a7507be19512f3a…](https://bazaar.abuse.ch/sample/211b7a7507be19512f3ad7a57d3f040572d07be4f5c48c113d60d352d2dc1d14/)

- **Familie:** ELF:Agent-EDA [Trj]
- **Erkannt von:** 12 von 73 Engines (16.4%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:Agent-EDA [Trj]
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (12/73):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:Agent-EDA [Trj]` |
| Avast | `ELF:Agent-EDA [Trj]` |
| Avira | `TR/LINUX.Agent.EDA` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.BackDoor.Vision.161` |
| F-Secure | `Trojan.TR/LINUX.Agent.EDA` |
| Kaspersky | `HEUR:Trojan.Linux.Agent.zb` |
| Microsoft 🛡️ | `Trojan:Script/Wacatac.B!ml` |
| Rising | `Backdoor.Mirai/Linux!1.14E0C (CLASSIC)` |
| Tamiza | `Trojan:Linux/IotBotnet.T3` |
| Tencent | `Trojan.Linux.Ddos.lsjra` |
| huorong | `Trojan/Linux.Mirai.kx` |

### [9fb51fccf531c56cd51a…](https://bazaar.abuse.ch/sample/9fb51fccf531c56cd51af6bd41ab4d0c426127385e3026081ae92a386b30e110/)

- **Familie:** Prometei
- **Erkannt von:** 32 von 73 Engines (43.8%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Trojan.Linux.Prometei.118
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Trojan.Linux.Prometei.118`

**Erkennende Engines (32/73):**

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
| McAfeeD | `Trojan:Win/Prometei.P` |
| MicroWorld-eScan | `Trojan.Linux.Prometei.118` |
| Microsoft 🛡️ | `Trojan:Linux/CoinMiner.MK!MTB` |
| Rising | `Backdoor.Prometei/Linux!1.DBE7 (CLASSIC)` |
| SentinelOne | `Static AI - Malicious ELF` |
| Skyhigh | `Prometei!FD30378972F3` |
| Tamiza | `Backdoor:Linux/CoinMiner.T1` |
| Tencent | `Backdoor.Linux.Prometei.c` |
| VIPRE | `Trojan.Linux.Prometei.118` |
| Varist | `E64/PrometeiS.C` |
| huorong | `Trojan/Prometei.c` |

### [f95044f96bb35ed30fbf…](https://bazaar.abuse.ch/sample/f95044f96bb35ed30fbf1f42a2ba0e70fc5a5153bd26e122244714ebc673567f/)

- **Familie:** Agent
- **Erkannt von:** 3 von 73 Engines (4.1%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** Backdoor/Linux.Agent.bc
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (3/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ESET-NOD32 | `Linux/Agent.BVZ trojan` |
| Tamiza | `Miner:Linux/StratumRivalKiller.A` |
| huorong | `Backdoor/Linux.Agent.bc` |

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

- **elf** (47×)
- **Foxveil** (22×)
- **Mach-O** (22×)
- **macho** (22×)
- **macOS** (22×)
- **ClickFix** (16×)
- **loader** (16×)
- **sh** (10×)
- **exe** (9×)
- **VisionBot** (8×)
- **BlackfishSecurity** (8×)
- **Darkfibr3** (8×)
- **CoinMiner** (7×)
- **Prometei** (6×)
- **AMOS** (6×)

## Änderungen – 24h-Vergleich

- ↑ **unbekannt** +18 (53→71)
- ↑ **VisionBot** +5 (6→11)
- ↑ **Prometei** +1 (5→6)
- neu: **Hajime** (2)
- ↓ **Mirai** -18 (20→2)
- ↑ **CoinMiner** +1 (1→2)
- neu: **ELF:Agent-EDA [Trj]** (1)
- neu: **SalatStealer** (1)
- neu: **Sliver** (1)
- neu: **PythonStealer** (1)
- weg: **ValleyRAT** (war 2)
- weg: **WARDENStealer** (war 2)

## Änderungen – 7d-Vergleich

- ↑ **unbekannt** +19 (52→71)
- ↑ **VisionBot** +1 (10→11)
- ↑ **Prometei** +1 (5→6)
- neu: **Hajime** (2)
- ↓ **Mirai** -20 (22→2)
- ↑ **CoinMiner** +1 (1→2)
- neu: **ELF:Agent-EDA [Trj]** (1)
- neu: **SalatStealer** (1)
- neu: **Sliver** (1)
- neu: **PythonStealer** (1)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 4.175 MB |
| σ Dateigröße | 9.952 MB |
| Ø Risiko-Score | 54.9/100 |
| Ø Klassifikations-Konfidenz | 55.3% |
| Samples mit VT | 4/101 |
| Samples mit MITRE | 8/101 |
| Eindeutige Familien | 13 |
| Eindeutige Tags | 67 |
| Unbekannte Familien | 13 (12.9%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 07:42 | [6eedd782abed…](https://bazaar.abuse.ch/sample/6eedd782abed7f2c242f7901fc3bfe5da7e98dcf55e94f127029eecc47357b6c/) | `elf` | unbekannt | 43.3 | – | – | 🇩🇪DE |
| 07:41 | [211b7a7507be…](https://bazaar.abuse.ch/sample/211b7a7507be19512f3ad7a57d3f040572d07be4f5c48c113d60d352d2dc1d14/) | `elf` | ELF:Agent-EDA [Trj] | 81.1 | 16.4% | 🟡 SCHWACH ERKANNT | 🇩🇪DE |
| 07:41 | [63cc85a2bddd…](https://bazaar.abuse.ch/sample/63cc85a2bdddde951f5e8fab7cc1d848f5030a62b3375e94aea26dbb7bb3bbb4/) | `elf` | unbekannt | 43.3 | – | – | 🇩🇪DE |
| 07:34 | [e5d9900f9519…](https://bazaar.abuse.ch/sample/e5d9900f951900ac5329ff4e5a4ee49a2545c439c1ae795f27fb86851a8fb755/) | `elf` | Hajime | 43.2 | – | – | 🇩🇪DE |
| 07:33 | [aa0fbd1bc8e6…](https://bazaar.abuse.ch/sample/aa0fbd1bc8e6f2cdf6d2b42c3d08c9ed28c51f00f8448a41906fb34809118d78/) | `elf` | unbekannt | 43.2 | – | – | 🇩🇪DE |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 20.12.2026 07:45 UTC*