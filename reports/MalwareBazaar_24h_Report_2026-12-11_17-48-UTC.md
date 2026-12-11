# MalwareBazaar – 11.12.2026 17:48 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `dca3fbe174b1693ef8f5…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **55** |
| Höchster Score | **88.9/100** – cb0e36788c237fd7… |
| Häufigste Familie | **Mirai** (47x) |
| Häufigster Typ | **elf** (64x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 5 Samples |
| MITRE gemappt | 49 Samples |
| Ø Dateigröße | 4.98 MB (σ=16.29) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 64 | 63.4%  ████████████ |
| `macho` | 17 | 16.8%  ███ |
| `exe` | 12 | 11.9%  ██ |
| `sh` | 4 | 4.0%   |
| `jar` | 3 | 3.0%   |
| `pdf` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | Mirai | 47 | 46.5% |
| 2 | unbekannt | 38 | 37.6% |
| 3 | Prometei | 9 | 8.9% |
| 4 | njrat | 2 | 2.0% |
| 5 | ti!AB7E15B36FFD | 1 | 1.0% |
| 6 | SilentNet | 1 | 1.0% |
| 7 | CoinMiner | 1 | 1.0% |
| 8 | SnappyClient | 1 | 1.0% |
| 9 | ConnectWise | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Botnet/IoT | 48 | 47.5% | 94% |
| Linux-Malware | 15 | 14.9% | 45% |
| Loader | 15 | 14.9% | 75% |
| Andere / Unbekannt | 8 | 7.9% | 20% |
| Windows-Malware | 6 | 5.9% | 35% |
| Infostealer | 4 | 4.0% | 75% |
| RAT | 2 | 2.0% | 95% |
| Trojaner | 2 | 2.0% | 65% |
| Maldoc | 1 | 1.0% | 35% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 55 | 54.5% |
| 🟠 HOCH | 16 | 15.8% |
| 🟡 MITTEL | 22 | 21.8% |
| 🟢 NIEDRIG | 8 | 7.9% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [cb0e36788c237f…](https://bazaar.abuse.ch/sample/cb0e36788c237fd70520d065490c38a91166e84875fd5153768f3feb881062c3/) | njrat | RAT | **88.9** | 🔴 KRITISCH | – | – | ? |
| [5c165f9e39d739…](https://bazaar.abuse.ch/sample/5c165f9e39d73940af48aca5d41d2cb9f237210d8af09e18ec35196f78041afa/) | njrat | RAT | **88.4** | 🔴 KRITISCH | – | – | ? |
| [ef758847a68cec…](https://bazaar.abuse.ch/sample/ef758847a68cec9f06e1cc353579e716915a413ccec0d4d30a997c597174a680/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [d017be9a8cabe4…](https://bazaar.abuse.ch/sample/d017be9a8cabe40fcda948e7000b4bb4705a33af885687f0696802b87fdb2628/) | Mirai | Botnet/IoT | **82.6** | 🔴 KRITISCH | – | – | ? |
| [46e56e1b47848c…](https://bazaar.abuse.ch/sample/46e56e1b47848c416ef5c748226141b8e347a111eb6275036c65478ffe3eed7d/) | Mirai | Botnet/IoT | **82.0** | 🔴 KRITISCH | – | – | ? |
| [d32fd18252754f…](https://bazaar.abuse.ch/sample/d32fd18252754f57a3954aa4847ec24a23cbd148968fd0d86c0740b08ffb6706/) | Mirai | Botnet/IoT | **81.8** | 🔴 KRITISCH | – | – | ? |
| [63604472937a52…](https://bazaar.abuse.ch/sample/63604472937a5277cb92fe09bec8ccf9c8267b1b08f76babd49230c1ae7ef09a/) | Mirai | Botnet/IoT | **81.3** | 🔴 KRITISCH | – | – | ? |
| [0786895da202ae…](https://bazaar.abuse.ch/sample/0786895da202ae8ae41fe3c2021e30a7d0518ee485ea7dd6680c036740e01cf9/) | Mirai | Botnet/IoT | **81.2** | 🔴 KRITISCH | – | – | ? |
| [d3e86ec459fe4a…](https://bazaar.abuse.ch/sample/d3e86ec459fe4a25f7cbf258022f364892c4aeeae7de51884a9f7892ee6083a7/) | Mirai | Botnet/IoT | **81.1** | 🔴 KRITISCH | – | – | ? |
| [285abe6af317ef…](https://bazaar.abuse.ch/sample/285abe6af317eff0369829623d1e79a4defe871cc8c9f7a3e1c1f9133c422d6c/) | Mirai | Botnet/IoT | **81.1** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.1% Erkennungsrate (6732/8301 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.1% | 6732/8301 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.5% | 6432/8301 |
| 6 | Kaspersky | 75.3% | 6251/8300 |
| 7 | Ad-Aware | 75.0% | 3/4 |
| 8 | Tamiza | 72.7% | 8/11 |
| 9 | Google | 71.3% | 5914/8297 |
| 10 | Rising | 68.6% | 5694/8301 |
| 11 | Varist | 66.1% | 5486/8296 |
| 12 | Tencent | 65.3% | 5275/8075 |
| 13 | AVG | 64.9% | 5380/8296 |
| 14 | Avast | 64.8% | 5380/8297 |
| 15 | huorong | 61.2% | 5076/8292 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 68 | 67.3% |
| 🍎 macOS | 17 | 16.8% |
| 🪟 Windows | 12 | 11.9% |
| ❓ Unbekannt | 3 | 3.0% |
| 📄 Dokument | 1 | 1.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 82 | 81.2% |
| MaaS-Loader | 17 | 16.8% |
| Trojanisierte Software | 1 | 1.0% |
| Phishing / E-Mail-Anhang | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 57 | 56.4% |
| 2 | 🇺🇸 US | 27 | 26.7% |
| 3 | 🇳🇱 NL | 3 | 3.0% |
| 4 | 🌐 EG | 3 | 3.0% |
| 5 | 🇨🇭 CH | 3 | 3.0% |
| 6 | 🇫🇷 FR | 2 | 2.0% |
| 7 | 🇪🇸 ES | 2 | 2.0% |
| 8 | 🇸🇬 SG | 1 | 1.0% |
| 9 | 🇨🇦 CA | 1 | 1.0% |
| 10 | 🇭🇺 HU | 1 | 1.0% |
| 11 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 49 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 47 |
| Lateral Movement | 47 |
| Command and Control | 2 |
| Collection | 2 |

<details><summary>cb0e36788c237fd70520… – njrat | 🔴 KRITISCH 88.9/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>5c165f9e39d73940af48… – njrat | 🔴 KRITISCH 88.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>ef758847a68cec9f06e1… – Mirai | 🔴 KRITISCH 84.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>d017be9a8cabe40fcda9… – Mirai | 🔴 KRITISCH 82.6/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>46e56e1b47848c416ef5… – Mirai | 🔴 KRITISCH 82.0/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [ab7e15b36ffdad5e790d…](https://bazaar.abuse.ch/sample/ab7e15b36ffdad5e790db476eb0ed16c6503ce2e96e99630c2235b6cf452a32c/)

- **Familie:** ti!AB7E15B36FFD
- **Erkannt von:** 5 von 73 Engines (6.9%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** ti!AB7E15B36FFD
- **VT-Reputation:** -1
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (5/73):**

| Engine | Erkannter Name |
|--------|----------------|
| Google | `Detected` |
| Ikarus | `Backdoor.Linux.Mirai` |
| Jiangmin | `TrojanDownloader.Linux.amz` |
| McAfeeD | `ti!AB7E15B36FFD` |
| Microsoft 🛡️ | `Trojan:Script/Wacatac.B!ml` |

### [a6678c9b8b0cecd48ff5…](https://bazaar.abuse.ch/sample/a6678c9b8b0cecd48ff53eac3d0bbadfa2468d17131b792cb4b8d8909ff9c9d8/)

- **Familie:** CoinMiner
- **Erkannt von:** 6 von 73 Engines (8.2%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** Trojan/Linux.CoinMiner.ff
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (6/73):**

| Engine | Erkannter Name |
|--------|----------------|
| Antiy-AVL | `Trojan[Miner]/JS.CoinMiner.xmr` |
| DrWeb | `Linux.BackDoor.Siggen.1146` |
| ESET-NOD32 | `Linux/Agent.BTK trojan` |
| Tamiza | `ML:Linux/Generic.T5` |
| Tencent | `Linux.Trojan.Linux.Iflw` |
| huorong | `Trojan/Linux.CoinMiner.ff` |

### [e06241a16aeac5a21848…](https://bazaar.abuse.ch/sample/e06241a16aeac5a218483bc1dc3c2cb0e6332b2eabdaa48282a07c21c85e95ab/)

- **Familie:** Mirai
- **Erkannt von:** 15 von 73 Engines (20.5%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:Mirai-DDO [Trj]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (15/73):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:Mirai-DDO [Trj]` |
| Antiy-AVL | `Trojan/Linux.Mirai` |
| Avast | `ELF:Mirai-DDO [Trj]` |
| Avira | `TR/LINUX.Mirai.DDO` |
| Cynet | `Malicious (score: 99)` |
| ESET-NOD32 | `Linux/Mirai.FSZ trojan` |
| F-Secure | `Trojan.TR/LINUX.Mirai.DDO` |
| Google | `Detected` |
| Ikarus | `Trojan.Linux.MiraiTR` |
| Kaspersky | `HEUR:Backdoor.Linux.Mirai.oc` |
| McAfeeD | `Trojan:Linux/Mirai.ERC` |
| Microsoft 🛡️ | `Trojan:Linux/Mirai.Y!MTB` |
| Sangfor | `Suspicious.Linux.Save.a` |
| Tamiza | `Backdoor:Linux/Gafgyt.B` |
| huorong | `Trojan/Linux.Mirai.oa` |

### [1803de04ea901efc40e9…](https://bazaar.abuse.ch/sample/1803de04ea901efc40e981978c0b1cfa5c9a434ca38c6756f031faefcda13264/)

- **Familie:** Mirai
- **Erkannt von:** 20 von 73 Engines (27.4%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:Mirai-CVH [Trj]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (20/73):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:Mirai-CVH [Trj]` |
| Antiy-AVL | `Trojan[Backdoor]/Linux.Mirai` |
| Avast | `ELF:Mirai-CVH [Trj]` |
| Avast-Mobile | `ELF:Mirai-CVH [Trj]` |
| Avira | `TR/LINUX.Mirai.CVH` |
| Cynet | `Malicious (score: 99)` |
| ESET-NOD32 | `Linux/Mirai.FSZ trojan` |
| F-Secure | `Trojan.TR/LINUX.Mirai.CVH` |
| Google | `Detected` |
| Ikarus | `Trojan.Linux.Mirai` |
| Kaspersky | `HEUR:Backdoor.Linux.Mirai.oc` |
| Lionic | `Trojan.ELF.Mirai.4!c` |
| McAfeeD | `Trojan:Linux/Mirai.ERC` |
| Microsoft 🛡️ | `Backdoor:Linux/Mirai.AR!MTB` |
| Sangfor | `Suspicious.Linux.Save.a` |
| Sophos | `Mal/Generic-S` |
| Tamiza | `Backdoor:Linux/Gafgyt.B` |
| Tencent | `Backdoor.Linux.Mirai.ck` |
| Varist | `E32/Mirai.AT.gen!Eldorado` |
| huorong | `Trojan/Linux.Mirai.oa` |

### [dca3fbe174b1693ef8f5…](https://bazaar.abuse.ch/sample/dca3fbe174b1693ef8f56558e13ae06ad583fe48711a977e4c44af00fe532000/) ⭐ **WOCHEN-SAMPLE**

- **Familie:** ConnectWise
- **Erkannt von:** 20 von 73 Engines (27.4%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Riskware.Win32.ConnectWise.1!c
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (20/73):**

| Engine | Erkannter Name |
|--------|----------------|
| Cylance | `Unsafe` |
| DeepInstinct | `MALICIOUS` |
| DrWeb | `Program.RemoteAdmin.975` |
| ESET-NOD32 | `Win32/RemoteAdmin.ConnectWiseControl.Q potentially unsafe application` |
| Google | `Detected` |
| Jiangmin | `Trojan.Agent.edgo` |
| Kaspersky | `not-a-virus:HEUR:RemoteAdmin.Win32.ConnectWise.gen` |
| Kingsoft | `Win32.HACKTOOL.RemoteAdmin.v` |
| Lionic | `Riskware.Win32.ConnectWise.1!c` |
| Microsoft 🛡️ | `Trojan:Win32/Qwexlafiba!rfn` |
| NANO-Antivirus | `Riskware.Win32.RemoteAdmin.ljylbz` |
| Rising | `Hacktool.ConnectWiseControl!8.17790 (CLOUD)` |
| SentinelOne | `Static AI - Suspicious PE` |
| Tencent | `Hacktool.Win32.ScreenConnect.16007504` |
| VBA32 | `BScope.Riskware.ConnectWise` |
| Varist | `W32/ConnectWise.AB.gen!Eldorado` |
| VirIT | `Trojan.Win32.GenusC.IYJ` |
| Yandex | `Riskware.RemoteAdmin!O4vT/8AeK2A` |
| Zillya | `Tool.Convagent.Win32.869` |
| huorong | `HackTool/ConnectWiseControl.i` |


## Top Tags

- **elf** (64×)
- **Mirai** (47×)
- **Torii** (41×)
- **ClickFix** (17×)
- **macho** (17×)
- **Foxveil** (15×)
- **Mach-O** (15×)
- **macOS** (15×)
- **loader** (14×)
- **exe** (11×)
- **honeypot** (10×)
- **Prometei** (9×)
- **signed** (4×)
- **minecraft** (4×)
- **sh** (4×)

## Änderungen – 24h-Vergleich

- ↓ **Mirai** -2 (49→47)
- ↑ **unbekannt** +16 (22→38)
- ↑ **Prometei** +3 (6→9)
- ↑ **njrat** +1 (1→2)
- neu: **ti!AB7E15B36FFD** (1)
- neu: **SilentNet** (1)
- neu: **SnappyClient** (1)
- weg: **RemcosRAT** (war 13)
- weg: **AsyncRAT** (war 2)
- weg: **Formbook** (war 2)
- weg: **GuLoader** (war 2)

## Änderungen – 7d-Vergleich

- ↑ **Mirai** +30 (17→47)
- ↓ **unbekannt** -9 (47→38)
- ↑ **Prometei** +5 (4→9)
- neu: **ti!AB7E15B36FFD** (1)
- neu: **SilentNet** (1)
- ↓ **CoinMiner** -1 (2→1)
- neu: **SnappyClient** (1)
- ↓ **ConnectWise** -1 (2→1)
- weg: **VShell** (war 5)
- weg: **Snowlight** (war 3)
- weg: **VisionBot** (war 5)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 4.982 MB |
| σ Dateigröße | 16.295 MB |
| Ø Risiko-Score | 66.5/100 |
| Ø Klassifikations-Konfidenz | 72.8% |
| Samples mit VT | 5/101 |
| Samples mit MITRE | 49/101 |
| Eindeutige Familien | 9 |
| Eindeutige Tags | 48 |
| Unbekannte Familien | 8 (7.9%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 17:39 | [ef758847a68c…](https://bazaar.abuse.ch/sample/ef758847a68cec9f06e1cc353579e716915a413ccec0d4d30a997c597174a680/) | `elf` | Mirai | 84.4 | – | – | 🌐SG |
| 17:10 | [eaa1b3f0b938…](https://bazaar.abuse.ch/sample/eaa1b3f0b938f4155690e0c68a1221b2554b474ff7618210cf021c24c12a7031/) | `exe` | unbekannt | 38.5 | – | – | 🇺🇸US |
| 16:56 | [657de9dfe850…](https://bazaar.abuse.ch/sample/657de9dfe850d1cbab1d4f7913cec7b253c53260024e75d6d7d7b6d8ad492a46/) | `exe` | unbekannt | 38.3 | – | – | 🇺🇸US |
| 16:50 | [cb0e36788c23…](https://bazaar.abuse.ch/sample/cb0e36788c237fd70520d065490c38a91166e84875fd5153768f3feb881062c3/) | `exe` | njrat | 88.9 | – | – | 🇳🇱NL |
| 16:48 | [4e82bb677fe3…](https://bazaar.abuse.ch/sample/4e82bb677fe34c499158444b3d3274443877e0c521658f7feef025194ac0a88e/) | `exe` | unbekannt | 38.2 | – | – | 🌐EG |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 11.12.2026 17:48 UTC*