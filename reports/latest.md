# MalwareBazaar – 12.12.2026 09:15 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `dca3fbe174b1693ef8f5…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **49** |
| Höchster Score | **97.0/100** – fec509e268b3dc41… |
| Häufigste Familie | **Mirai** (41x) |
| Häufigster Typ | **elf** (70x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 5 Samples |
| MITRE gemappt | 45 Samples |
| Ø Dateigröße | 1.41 MB (σ=4.14) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 70 | 69.3%  █████████████ |
| `sh` | 11 | 10.9%  ██ |
| `exe` | 9 | 8.9%  █ |
| `macho` | 4 | 4.0%   |
| `tar` | 2 | 2.0%   |
| `jar` | 1 | 1.0%   |
| `py` | 1 | 1.0%   |
| `ps1` | 1 | 1.0%   |
| `php` | 1 | 1.0%   |
| `msi` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | Mirai | 41 | 40.6% |
| 2 | unbekannt | 34 | 33.7% |
| 3 | Prometei | 9 | 8.9% |
| 4 | CoinMiner | 7 | 6.9% |
| 5 | AsyncRAT | 3 | 3.0% |
| 6 | Snowlight | 2 | 2.0% |
| 7 | WannaCry | 1 | 1.0% |
| 8 | DDoSAgent | 1 | 1.0% |
| 9 | Masscan | 1 | 1.0% |
| 10 | AMOS | 1 | 1.0% |
| 11 | ConnectWise | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Botnet/IoT | 42 | 41.6% | 95% |
| Linux-Malware | 26 | 25.7% | 45% |
| Andere / Unbekannt | 8 | 7.9% | 20% |
| Cryptominer | 7 | 6.9% | 75% |
| Windows-Malware | 5 | 5.0% | 35% |
| Infostealer | 3 | 3.0% | 82% |
| RAT | 3 | 3.0% | 95% |
| Loader | 3 | 3.0% | 75% |
| Trojaner | 2 | 2.0% | 65% |
| Ransomware | 1 | 1.0% | 95% |
| Backdoor | 1 | 1.0% | 75% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 49 | 48.5% |
| 🟠 HOCH | 13 | 12.9% |
| 🟡 MITTEL | 29 | 28.7% |
| 🟢 NIEDRIG | 10 | 9.9% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [fec509e268b3dc…](https://bazaar.abuse.ch/sample/fec509e268b3dc415e11970120117419ac2fbee4fe3e72d2d773ff837c19fec6/) | WannaCry | Ransomware | **97.0** | 🔴 KRITISCH | – | – | ? |
| [95adcec227bce1…](https://bazaar.abuse.ch/sample/95adcec227bce11eaa43718c06bc400dbd227674def90c21229074ffea739618/) | AsyncRAT | RAT | **89.3** | 🔴 KRITISCH | – | – | ? |
| [7ca18beaa25a8a…](https://bazaar.abuse.ch/sample/7ca18beaa25a8aff2597b7782f76a83be08126b351110b8edf527afbdf8d5c96/) | AsyncRAT | RAT | **88.7** | 🔴 KRITISCH | – | – | ? |
| [f8852801a01c75…](https://bazaar.abuse.ch/sample/f8852801a01c7522af83b6e2459a983d36569e7d606e0c909b7dd87ea5d2fced/) | AsyncRAT | RAT | **88.6** | 🔴 KRITISCH | – | – | ? |
| [1f26540012ab51…](https://bazaar.abuse.ch/sample/1f26540012ab51eec0f7d963825e02c73b9371eb1e34661fd5f1c881c354d5d7/) | AMOS | Infostealer | **86.1** | 🔴 KRITISCH | – | – | ? |
| [8a644a45894bcc…](https://bazaar.abuse.ch/sample/8a644a45894bccf9be3417ba88e8ba01eed7f3aa84b66752a9f996faacd5e1cf/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |
| [78966dff52c33d…](https://bazaar.abuse.ch/sample/78966dff52c33d5a8f3dbf61d1ca70f7016df4b94870291bff3bf9a6e2aa740f/) | Mirai | Botnet/IoT | **83.6** | 🔴 KRITISCH | – | – | ? |
| [29f590dfb8909f…](https://bazaar.abuse.ch/sample/29f590dfb8909f90d8e39a5c0609098cea3c75d62918feeca58a32cbf666394a/) | Mirai | Botnet/IoT | **83.6** | 🔴 KRITISCH | – | – | ? |
| [1ee10005a23dc1…](https://bazaar.abuse.ch/sample/1ee10005a23dc178a5bd59f8bab41f3462fa643d07621453e708a9eae48b0733/) | Mirai | Botnet/IoT | **83.6** | 🔴 KRITISCH | – | – | ? |
| [4551f5efdf8af2…](https://bazaar.abuse.ch/sample/4551f5efdf8af2a1a382e741bddae079fe4248ba650afe58014fd7935175ee24/) | Mirai | Botnet/IoT | **83.6** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.1% Erkennungsrate (6736/8306 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.1% | 6736/8306 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.5% | 6435/8306 |
| 6 | Kaspersky | 75.3% | 6255/8305 |
| 7 | Ad-Aware | 75.0% | 3/4 |
| 8 | Google | 71.3% | 5916/8302 |
| 9 | Rising | 68.6% | 5697/8306 |
| 10 | Varist | 66.1% | 5489/8301 |
| 11 | Tencent | 65.3% | 5279/8080 |
| 12 | Avast | 64.8% | 5383/8302 |
| 13 | AVG | 64.8% | 5383/8301 |
| 14 | Tamiza | 62.5% | 10/16 |
| 15 | huorong | 61.2% | 5080/8297 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 82 | 81.2% |
| 🪟 Windows | 11 | 10.9% |
| ❓ Unbekannt | 4 | 4.0% |
| 🍎 macOS | 4 | 4.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 97 | 96.0% |
| MaaS-Loader | 2 | 2.0% |
| Exploit / N-Day | 1 | 1.0% |
| Trojanisierte Software | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 60 | 59.4% |
| 2 | 🇺🇸 US | 27 | 26.7% |
| 3 | 🇪🇸 ES | 3 | 3.0% |
| 4 | 🇳🇱 NL | 3 | 3.0% |
| 5 | 🇸🇬 SG | 3 | 3.0% |
| 6 | 🇨🇿 CZ | 1 | 1.0% |
| 7 | 🌐 IL | 1 | 1.0% |
| 8 | 🇨🇭 CH | 1 | 1.0% |
| 9 | 🇫🇷 FR | 1 | 1.0% |
| 10 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 45 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 42 |
| Lateral Movement | 42 |
| Command and Control | 3 |
| Execution | 3 |

<details><summary>95adcec227bce11eaa43… – AsyncRAT | 🔴 KRITISCH 89.3/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Execution | [T1059](https://attack.mitre.org/techniques/T1059/) | Command and Scripting Interpreter |

</details>
<details><summary>7ca18beaa25a8aff2597… – AsyncRAT | 🔴 KRITISCH 88.7/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Execution | [T1059](https://attack.mitre.org/techniques/T1059/) | Command and Scripting Interpreter |

</details>
<details><summary>f8852801a01c7522af83… – AsyncRAT | 🔴 KRITISCH 88.6/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Execution | [T1059](https://attack.mitre.org/techniques/T1059/) | Command and Scripting Interpreter |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [1a25c8dd6931202e751b…](https://bazaar.abuse.ch/sample/1a25c8dd6931202e751ba9cfd920cf961283edd52619951cfae94c186811f53f/)

- **Familie:** CoinMiner
- **Erkannt von:** 2 von 73 Engines (2.7%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** HEUR:Trojan-Downloader.Shell.Miner.j
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (2/73):**

| Engine | Erkannter Name |
|--------|----------------|
| Fortinet | `BASH/CoinMiner.A!tr` |
| Kaspersky | `HEUR:Trojan-Downloader.Shell.Miner.j` |

### [4279ddd007dddb9934eb…](https://bazaar.abuse.ch/sample/4279ddd007dddb9934eb06f3e8e497f043b402aaa8a1717fd8638b95f04d3c43/)

- **Familie:** Mirai
- **Erkannt von:** 36 von 73 Engines (49.3%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Trojan.Linux.Mirai.39500712
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Trojan.Linux.Mirai.39500712`

**Erkennende Engines (36/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Trojan.Linux.Mirai.39500712` |
| AVG | `ELF:Agent-BCV [Trj]` |
| AhnLab-V3 | `Trojan/Linux.Truncpx.26372` |
| Antiy-AVL | `Trojan[Backdoor]/Linux.Mirai` |
| Arcabit | `Trojan.Linux.Mirai.D25ABBA8` |
| Avast | `ELF:Agent-BCV [Trj]` |
| Avast-Mobile | `ELF:Agent-BCV [Trj]` |
| Avira | `TR/LINUX.Agent.BCV` |
| BitDefender 🛡️ | `Trojan.Linux.Mirai.39500712` |
| CTX | `elf.trojan.mirai` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.Mirai.4873` |
| ESET-NOD32 | `Linux/Mozi.A trojan` |
| Elastic | `Linux.Generic.Threat` |
| Emsisoft | `Trojan.Linux.Mirai.39500712 (B)` |
| F-Secure | `Trojan.TR/LINUX.Agent.BCV` |
| Fortinet | `ELF/Mirai.B!tr` |
| GData | `Trojan.Linux.Mirai.39500712` |
| Google | `Detected` |
| Ikarus | `LINUX.Agent` |
| Jiangmin | `Backdoor.Linux.fiyg` |
| Kaspersky | `HEUR:Backdoor.Linux.Mirai.b` |
| MaxSecure | `Backdoor.WIN32.090621.Linux.Mirai.b.YR` |
| MicroWorld-eScan | `Trojan.Linux.Mirai.39500712` |
| Microsoft 🛡️ | `Backdoor:Linux/Mirai.I!xp` |
| Rising | `Backdoor.Mozi/Linux!1.10195 (CLASSIC)` |
| SentinelOne | `Static AI - Malicious ELF` |
| Skyhigh | `GenericRXNP-FP!C4FF85426460` |
| Tencent | `Backdoor.Linux.Mirai.ck` |
| TrellixENS | `GenericRXNP-FP!C4FF85426460` |
| VBA32 | `Trojan.Linux.Mirai` |
| VIPRE | `Trojan.Linux.Mirai.39500712` |
| Varist | `E32/Mozi.B` |
| VirIT | `Linux.Mirai.HFL` |
| Zillya | `Trojan.Mirai.Linux.74014` |
| huorong | `Trojan/Linux.Agent.cp` |

### [3521c790d79c081721da…](https://bazaar.abuse.ch/sample/3521c790d79c081721daef6817e13d0a35659d3483ef927dccc1e87e61434a7c/)

- **Familie:** Mirai
- **Erkannt von:** 24 von 73 Engines (32.9%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Trojan.Linux.Mirai.39504433
- **VT-Reputation:** 0
- **Microsoft Defender:** ✓ **JA** – `Trojan.Linux.Mirai.39504433`

**Erkennende Engines (24/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Trojan.Linux.Mirai.39504433` |
| AVG | `ELF:MiraiDownloader-RA [Drp]` |
| AhnLab-V3 | `Downloader/Linux.Mirai.XE120` |
| Antiy-AVL | `Trojan[Downloader]/Linux.Mirai` |
| Arcabit | `Trojan.Linux.Mirai.D25ACA31` |
| Avast | `ELF:MiraiDownloader-RA [Drp]` |
| Avast-Mobile | `ELF:MiraiDownloader-QZ [Drp]` |
| Avira | `DR/LINUX.MiraiDown.RA` |
| BitDefender 🛡️ | `Trojan.Linux.Mirai.39504433` |
| CTX | `elf.trojan.mirai` |
| Cynet | `Malicious (score: 99)` |
| Emsisoft | `Trojan.Linux.Mirai.39504433 (B)` |
| F-Secure | `Dropper.DR/LINUX.MiraiDown.RA` |
| GData | `Trojan.Linux.Mirai.39504433` |
| Jiangmin | `TrojanDownloader.Linux.amz` |
| Kaspersky | `HEUR:Trojan-Downloader.Linux.Mirai.d` |
| McAfeeD | `ti!3521C790D79C` |
| MicroWorld-eScan | `Trojan.Linux.Mirai.39504433` |
| Microsoft 🛡️ | `Backdoor:Linux/Mirai.GZ!MTB` |
| Sangfor | `Suspicious.Linux.Save.a` |
| Tamiza | `Trojan:Linux/TinyHttpStager.T3` |
| Tencent | `OB:Trojan.Linux.Agent.mqira` |
| VIPRE | `Trojan.Linux.Mirai.39504433` |
| huorong | `Trojan/Linux.Mirai.t` |

### [0fada40f1a84640e13be…](https://bazaar.abuse.ch/sample/0fada40f1a84640e13be8a5345a8ecbaac9fecc5ca53c8f3b78adf890942d99e/)

- **Familie:** Prometei
- **Erkannt von:** 37 von 73 Engines (50.7%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Trojan.Linux.Prometei.118
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Trojan.Linux.Prometei.118`

**Erkennende Engines (37/73):**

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
| Lionic | `Trojan.Linux.Prometei.4!c` |
| McAfeeD | `Trojan:Win/Prometei.P` |
| MicroWorld-eScan | `Trojan.Linux.Prometei.118` |
| Microsoft 🛡️ | `Trojan:Linux/CoinMiner.MK!MTB` |
| Rising | `Backdoor.Prometei/Linux!1.DBE7 (CLASSIC)` |
| Sangfor | `Backdoor.Linux.Prometei.Vtpn` |
| SentinelOne | `Static AI - Malicious ELF` |
| Skyhigh | `Prometei!2061CA834F1D` |
| Sophos | `Mal/Generic-S` |
| Symantec | `Trojan.Promete!ATN` |
| Tamiza | `Backdoor:Linux/CoinMiner.T1` |
| Tencent | `Backdoor.Linux.Prometei.c` |
| VIPRE | `Trojan.Linux.Prometei.118` |
| Varist | `E64/PrometeiS.C` |
| alibabacloud | `Backdoor:Linux/Prometei.CZ` |
| huorong | `Trojan/Prometei.c` |

### [dca3fbe174b1693ef8f5…](https://bazaar.abuse.ch/sample/dca3fbe174b1693ef8f56558e13ae06ad583fe48711a977e4c44af00fe532000/) ⭐ **WOCHEN-SAMPLE**

- **Familie:** ConnectWise
- **Erkannt von:** 18 von 73 Engines (24.7%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** RemoteTool ( 005d29b61 )
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (18/73):**

| Engine | Erkannter Name |
|--------|----------------|
| Cylance | `Unsafe` |
| DrWeb | `Program.RemoteAdmin.975` |
| ESET-NOD32 | `Win32/RemoteAdmin.ConnectWiseControl.Q potentially unsafe application` |
| Jiangmin | `Trojan.Agent.edgo` |
| K7AntiVirus | `RemoteTool ( 005d29b61 )` |
| K7GW | `RemoteTool ( 005d29b61 )` |
| Kingsoft | `Win32.HACKTOOL.RemoteAdmin.v` |
| Lionic | `Riskware.Win32.ConnectWise.1!c` |
| MaxSecure | `Trojan.Malware.331091061.susgen` |
| Microsoft 🛡️ | `Trojan:Win32/Qwexlafiba!rfn` |
| NANO-Antivirus | `Riskware.Win32.RemoteAdmin.ljylbz` |
| Rising | `Hacktool.ConnectWiseControl!8.17790 (CLOUD)` |
| SentinelOne | `Static AI - Suspicious PE` |
| Tencent | `Hacktool.Win32.ScreenConnect.16007504` |
| Varist | `W32/ConnectWise.AB.gen!Eldorado` |
| VirIT | `Trojan.Win32.GenusC.IYJ` |
| Yandex | `Riskware.RemoteAdmin!O4vT/8AeK2A` |
| huorong | `HackTool/ConnectWiseControl.i` |


## Top Tags

- **elf** (69×)
- **Mirai** (36×)
- **honeypot** (19×)
- **cowrie** (13×)
- **sh** (11×)
- **Prometei** (9×)
- **exe** (8×)
- **CoinMiner** (7×)
- **Torii** (6×)
- **mirai** (5×)
- **ssh** (5×)
- **mips** (5×)
- **ClickFix** (4×)
- **Mach-O** (4×)
- **macho** (4×)

## Änderungen – 24h-Vergleich

- ↓ **Mirai** -6 (47→41)
- ↓ **unbekannt** -4 (38→34)
- ↑ **CoinMiner** +6 (1→7)
- neu: **AsyncRAT** (3)
- neu: **Snowlight** (2)
- neu: **WannaCry** (1)
- neu: **DDoSAgent** (1)
- neu: **Masscan** (1)
- neu: **AMOS** (1)
- weg: **njrat** (war 2)

## Änderungen – 7d-Vergleich

- ↑ **Mirai** +23 (18→41)
- ↓ **unbekannt** -12 (46→34)
- ↑ **Prometei** +4 (5→9)
- ↑ **CoinMiner** +4 (3→7)
- neu: **AsyncRAT** (3)
- ↓ **Snowlight** -2 (4→2)
- neu: **WannaCry** (1)
- neu: **Masscan** (1)
- neu: **AMOS** (1)
- weg: **njrat** (war 2)
- weg: **VShell** (war 3)
- weg: **VisionBot** (war 5)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 1.414 MB |
| σ Dateigröße | 4.140 MB |
| Ø Risiko-Score | 64.0/100 |
| Ø Klassifikations-Konfidenz | 69.9% |
| Samples mit VT | 5/101 |
| Samples mit MITRE | 45/101 |
| Eindeutige Familien | 11 |
| Eindeutige Tags | 57 |
| Unbekannte Familien | 8 (7.9%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 09:04 | [5ce732745439…](https://bazaar.abuse.ch/sample/5ce73274543963dcb24c1ec1b4f224df34f0c883ef07ed3fa27fd84a2b89dc73/) | `jar` | unbekannt | 82.1 | – | – | 🌐CZ |
| 08:52 | [8a644a45894b…](https://bazaar.abuse.ch/sample/8a644a45894bccf9be3417ba88e8ba01eed7f3aa84b66752a9f996faacd5e1cf/) | `elf` | Mirai | 84.2 | – | – | 🇩🇪DE |
| 08:45 | [3181e4c37e39…](https://bazaar.abuse.ch/sample/3181e4c37e3905b549b177413594d6751302ee9a9df8cd284d303beddc21b2bb/) | `macho` | unbekannt | 32.3 | – | – | 🇺🇸US |
| 08:44 | [fd29a9682a3b…](https://bazaar.abuse.ch/sample/fd29a9682a3b86baaf27bc30ee2d502f8e7a3ad8da2e04c6f00c5e47d352b1ed/) | `macho` | unbekannt | 32.3 | – | – | 🇺🇸US |
| 08:44 | [6e6988692f49…](https://bazaar.abuse.ch/sample/6e6988692f49b95d06af49c95a555f1473a58c1c1f4363051da11ceebbd6993f/) | `macho` | unbekannt | 32.3 | – | – | 🇺🇸US |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 12.12.2026 09:15 UTC*