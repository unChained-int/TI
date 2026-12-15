# MalwareBazaar – 15.12.2026 04:40 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `dca3fbe174b1693ef8f5…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **33** |
| Höchster Score | **87.9/100** – f8332dea0538cbde… |
| Häufigste Familie | **unbekannt** (47x) |
| Häufigster Typ | **elf** (64x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 5 Samples |
| MITRE gemappt | 29 Samples |
| Ø Dateigröße | 3.15 MB (σ=12.73) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 64 | 63.4%  ████████████ |
| `exe` | 28 | 27.7%  █████ |
| `macho` | 4 | 4.0%   |
| `apk` | 2 | 2.0%   |
| `sh` | 2 | 2.0%   |
| `dll` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 47 | 46.5% |
| 2 | Mirai | 27 | 26.7% |
| 3 | VisionBot | 12 | 11.9% |
| 4 | Prometei | 5 | 5.0% |
| 5 | Snowlight | 3 | 3.0% |
| 6 | AsyncRAT | 2 | 2.0% |
| 7 | ELF:MiraiDownloader-BF [Drp] | 1 | 1.0% |
| 8 | VShell | 1 | 1.0% |
| 9 | ELF:Downloader-BR [Drp] | 1 | 1.0% |
| 10 | MalwareX-gen [Pws] | 1 | 1.0% |
| 11 | ConnectWise | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Linux-Malware | 36 | 35.6% | 45% |
| Botnet/IoT | 28 | 27.7% | 94% |
| Windows-Malware | 23 | 22.8% | 35% |
| RAT | 3 | 3.0% | 88% |
| Loader | 3 | 3.0% | 72% |
| Andere / Unbekannt | 3 | 3.0% | 20% |
| Android-Malware | 2 | 2.0% | 45% |
| Infostealer | 2 | 2.0% | 75% |
| Trojaner | 1 | 1.0% | 65% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 33 | 32.7% |
| 🟠 HOCH | 4 | 4.0% |
| 🟡 MITTEL | 61 | 60.4% |
| 🟢 NIEDRIG | 3 | 3.0% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [f8332dea0538cb…](https://bazaar.abuse.ch/sample/f8332dea0538cbdeaaf40a69c1e6499fe8069bc2c17ff4de5110ba0377a322f1/) | AsyncRAT | RAT | **87.9** | 🔴 KRITISCH | – | – | ? |
| [1e9e065f97dc0a…](https://bazaar.abuse.ch/sample/1e9e065f97dc0a3c636e05b638df0ab74d55cb0c67c7790fe99ce922c2cf6554/) | AsyncRAT | RAT | **87.9** | 🔴 KRITISCH | – | – | ? |
| [e533eac65df6db…](https://bazaar.abuse.ch/sample/e533eac65df6dbe6acf6280da5b0d1906017af764d9c644c408015da2382da6d/) | Mirai | Botnet/IoT | **83.7** | 🔴 KRITISCH | – | – | ? |
| [8d0b961379a6ec…](https://bazaar.abuse.ch/sample/8d0b961379a6ecca5cc10cf0695b60c5b7a0ddca1658c7b979621ae51c3a8cdf/) | Mirai | Botnet/IoT | **82.7** | 🔴 KRITISCH | – | – | ? |
| [8179cd3241e9c7…](https://bazaar.abuse.ch/sample/8179cd3241e9c70db73070bfece18eb0ea37614cedf5793bc8309fe500663539/) | Mirai | Botnet/IoT | **82.3** | 🔴 KRITISCH | – | – | ? |
| [fa85ef99c87346…](https://bazaar.abuse.ch/sample/fa85ef99c8734655ee28ed91851ce008125233ab619fc6c9b59d71f1f89c1d4e/) | Mirai | Botnet/IoT | **82.2** | 🔴 KRITISCH | – | – | ? |
| [04b1af307c10e6…](https://bazaar.abuse.ch/sample/04b1af307c10e6bc6bb961cdad292483aa8c11f3865b5f8ac8d483c6dd71946f/) | Mirai | Botnet/IoT | **82.1** | 🔴 KRITISCH | – | – | ? |
| [5d14d507db87ea…](https://bazaar.abuse.ch/sample/5d14d507db87eaa0f89f6063fea8935d50dd83601b54c18c76689d5531ad3062/) | Mirai | Botnet/IoT | **82.1** | 🔴 KRITISCH | – | – | ? |
| [be53be4e3ac206…](https://bazaar.abuse.ch/sample/be53be4e3ac20691436f922455374dd6d267690ad36ec079f991a9bac461cee9/) | Mirai | Botnet/IoT | **82.1** | 🔴 KRITISCH | – | – | ? |
| [973bd286ac24a0…](https://bazaar.abuse.ch/sample/973bd286ac24a06b2ee8f5733e97970e880cb14528f1b4b66661f07e58d2f549/) | Mirai | Botnet/IoT | **82.1** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.1% Erkennungsrate (6751/8324 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.1% | 6751/8324 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.5% | 6448/8324 |
| 6 | Kaspersky | 75.3% | 6266/8323 |
| 7 | Ad-Aware | 75.0% | 3/4 |
| 8 | Google | 71.3% | 5930/8320 |
| 9 | Rising | 68.5% | 5706/8324 |
| 10 | Varist | 66.1% | 5500/8319 |
| 11 | Tencent | 65.3% | 5290/8098 |
| 12 | Avast | 64.8% | 5392/8320 |
| 13 | AVG | 64.8% | 5392/8319 |
| 14 | huorong | 61.2% | 5092/8315 |
| 15 | McAfeeD | 61.1% | 5079/8316 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 67 | 66.3% |
| 🪟 Windows | 28 | 27.7% |
| 🍎 macOS | 4 | 4.0% |
| 🤖 Android | 2 | 2.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 97 | 96.0% |
| MaaS-Loader | 2 | 2.0% |
| APK-Sideloading | 2 | 2.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 45 | 44.6% |
| 2 | 🇺🇸 US | 37 | 36.6% |
| 3 | 🇫🇷 FR | 6 | 5.9% |
| 4 | 🇪🇸 ES | 4 | 4.0% |
| 5 | 🇨🇦 CA | 3 | 3.0% |
| 6 | 🌐 MY | 2 | 2.0% |
| 7 | 🇳🇱 NL | 2 | 2.0% |
| 8 | 🇯🇵 JP | 1 | 1.0% |
| 9 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 29 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 27 |
| Lateral Movement | 27 |
| Command and Control | 2 |
| Execution | 2 |

<details><summary>f8332dea0538cbdeaaf4… – AsyncRAT | 🔴 KRITISCH 87.9/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Execution | [T1059](https://attack.mitre.org/techniques/T1059/) | Command and Scripting Interpreter |

</details>
<details><summary>1e9e065f97dc0a3c636e… – AsyncRAT | 🔴 KRITISCH 87.9/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Execution | [T1059](https://attack.mitre.org/techniques/T1059/) | Command and Scripting Interpreter |

</details>
<details><summary>e533eac65df6dbe6acf6… – Mirai | 🔴 KRITISCH 83.7/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>8d0b961379a6ecca5cc1… – Mirai | 🔴 KRITISCH 82.7/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>8179cd3241e9c70db730… – Mirai | 🔴 KRITISCH 82.3/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [42badcee7db93a720ffc…](https://bazaar.abuse.ch/sample/42badcee7db93a720ffcb6ee7d956600a026ee45e8bdd9d9b29db767a20410ae/)

- **Familie:** ELF:MiraiDownloader-BF [Drp]
- **Erkannt von:** 10 von 73 Engines (13.7%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:MiraiDownloader-BF [Drp]
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (10/73):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:MiraiDownloader-BF [Drp]` |
| AhnLab-V3 | `Downloader/Linux.Mirai.XE118` |
| Avast | `ELF:MiraiDownloader-BF [Drp]` |
| Avast-Mobile | `ELF:MiraiDownloader-QZ [Drp]` |
| Avira | `DR/LINUX.MiraiDown.BF` |
| Cynet | `Malicious (score: 99)` |
| F-Secure | `Dropper.DR/LINUX.MiraiDown.BF` |
| Microsoft 🛡️ | `Backdoor:Linux/Mirai.FX!MTB` |
| Tamiza | `Trojan:Linux/TinyHttpStager.T3` |
| huorong | `Trojan/Linux.Mirai.t` |

### [7ebcf221bc937f6d5f1b…](https://bazaar.abuse.ch/sample/7ebcf221bc937f6d5f1b71b2122cf98b81347ad9f672dce01e9720e50d94383c/)

- **Familie:** ELF:Downloader-BR [Drp]
- **Erkannt von:** 21 von 73 Engines (28.8%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:Downloader-BR [Drp]
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (21/73):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:Downloader-BR [Drp]` |
| Antiy-AVL | `Trojan/Linux.Multiverze` |
| Avast | `ELF:Downloader-BR [Drp]` |
| Avast-Mobile | `ELF:Downloader-BR [Drp]` |
| Avira | `DR/LINUX.Downloade.BR` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.DownLoader.2312` |
| ESET-NOD32 | `Linux/TrojanDownloader.Agent.IT trojan` |
| Elastic | `Linux.Generic.Threat` |
| F-Secure | `Dropper.DR/LINUX.Downloade.BR` |
| Fortinet | `ELF/Agent.IT!tr` |
| Ikarus | `Trojan-Downloader.Linux.Agent` |
| Kaspersky | `HEUR:Trojan.Linux.Agent.pm` |
| Microsoft 🛡️ | `Trojan:Linux/SAgnt.AI!MTB` |
| Rising | `Downloader.Agent/Linux!8.13C9D (TFE:14:7f7dlmYAy1C)` |
| SentinelOne | `Static AI - Malicious ELF` |
| Tamiza | `Trojan:Linux/FilelessTcpStager.T3` |
| Tencent | `Trojan.Linux.Downloader.cbh` |
| Varist | `E32/Agent.DB.gen!Eldorado` |
| alibabacloud | `Trojan[downloader]:Linux/Agent.7a308702` |
| huorong | `TrojanDownloader/Linux.Agent.bw` |

### [dcf3f4c1c739a0dc1067…](https://bazaar.abuse.ch/sample/dcf3f4c1c739a0dc1067ebda5c8666bd42cd0179486faa01f7034b299780a5e7/)

- **Familie:** MalwareX-gen [Pws]
- **Erkannt von:** 18 von 73 Engines (24.7%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** MalwareX-gen [Pws]
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (18/73):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `MalwareX-gen [Pws]` |
| Avast | `MalwareX-gen [Pws]` |
| Avira | `TR/W64.MalwareX` |
| Cylance | `Unsafe` |
| Cynet | `Malicious (score: 99)` |
| DeepInstinct | `MALICIOUS` |
| ESET-NOD32 | `Win64/Packed.VMProtect.AN suspicious application` |
| Elastic | `malicious (high confidence)` |
| Google | `Detected` |
| Ikarus | `Trojan.Win64.Spy` |
| Kaspersky | `VHO:Trojan.Win64.Convagent.gen` |
| Microsoft 🛡️ | `Trojan:Win32/Sabsik.EN.A!ml` |
| Paloalto | `generic.ml` |
| Rising | `Backdoor.Lotok!8.111D5 (CLOUD)` |
| Symantec | `ML.Attribute.HighConfidence` |
| Tamiza | `ML:Win64/Generic.T5` |
| alibabacloud | `VirTool:Win/Packed.VMProtect.AT` |
| huorong | `Backdoor/W64.Lotok.fs!crit` |

### [af4e4c0531ce063c7072…](https://bazaar.abuse.ch/sample/af4e4c0531ce063c7072dc02bed21f7c0614a8c6fc28e44e00f0d69f529c3699/)

- **Familie:** Mirai
- **Erkannt von:** 13 von 73 Engines (17.8%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:MiraiDownloader-BF [Drp]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (13/73):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:MiraiDownloader-BF [Drp]` |
| AhnLab-V3 | `Downloader/Linux.Mirai.XE118` |
| Avast | `ELF:MiraiDownloader-BF [Drp]` |
| Avast-Mobile | `ELF:MiraiDownloader-QZ [Drp]` |
| Avira | `DR/LINUX.MiraiDown.BF` |
| Cynet | `Malicious (score: 99)` |
| Elastic | `Linux.Generic.Threat` |
| F-Secure | `Dropper.DR/LINUX.MiraiDown.BF` |
| Google | `Detected` |
| Ikarus | `HTML.Bitrep` |
| Kaspersky | `HEUR:Trojan-Downloader.Linux.Mirai.d` |
| Microsoft 🛡️ | `Backdoor:Linux/Mirai.FX!MTB` |
| huorong | `Trojan/Linux.Mirai.t` |

### [dca3fbe174b1693ef8f5…](https://bazaar.abuse.ch/sample/dca3fbe174b1693ef8f56558e13ae06ad583fe48711a977e4c44af00fe532000/) ⭐ **WOCHEN-SAMPLE**

- **Familie:** ConnectWise
- **Erkannt von:** 23 von 73 Engines (31.5%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** RemoteTool ( 005d29b61 )
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (23/73):**

| Engine | Erkannter Name |
|--------|----------------|
| Cylance | `Unsafe` |
| DrWeb | `Program.RemoteAdmin.975` |
| ESET-NOD32 | `Win32/RemoteAdmin.ConnectWiseControl.Q potentially unsafe application` |
| Google | `Detected` |
| Ikarus | `Win32.SuspectCrc` |
| Jiangmin | `Trojan.Agent.edgo` |
| K7AntiVirus | `RemoteTool ( 005d29b61 )` |
| K7GW | `RemoteTool ( 005d29b61 )` |
| Kaspersky | `not-a-virus:HEUR:RemoteAdmin.Win32.ConnectWise.gen` |
| Kingsoft | `Win32.HACKTOOL.RemoteAdmin.v` |
| Lionic | `Riskware.Win32.ConnectWiseControl.1!c` |
| MaxSecure | `Trojan.Malware.331091061.susgen` |
| Microsoft 🛡️ | `Trojan:Win32/Qwexlafiba!rfn` |
| NANO-Antivirus | `Riskware.Win32.RemoteAdmin.ljylbz` |
| SentinelOne | `Static AI - Suspicious PE` |
| Tencent | `Hacktool.Win32.ScreenConnect.16007504` |
| TrellixENS | `Artemis!4A1EBF59ACEB` |
| VBA32 | `BScope.Riskware.ConnectWise` |
| Varist | `W32/ConnectWise.AB.gen!Eldorado` |
| VirIT | `Trojan.Win32.GenusC.IYJ` |
| Yandex | `Riskware.RemoteAdmin!O4vT/8AeK2A` |
| Zillya | `Tool.Convagent.Win32.869` |
| huorong | `HackTool/ConnectWiseControl.i` |


## Top Tags

- **elf** (64×)
- **exe** (28×)
- **Mirai** (27×)
- **honeypot** (9×)
- **cowrie** (8×)
- **VisionBot** (8×)
- **ClickFix** (6×)
- **arm** (5×)
- **signed** (5×)
- **Prometei** (5×)
- **Foxveil** (4×)
- **Mach-O** (4×)
- **macho** (4×)
- **macOS** (4×)
- **upx-dec** (4×)

## Änderungen – 24h-Vergleich

- ↓ **unbekannt** -5 (52→47)
- ↓ **Mirai** -2 (29→27)
- ↑ **VisionBot** +6 (6→12)
- ↑ **Prometei** +4 (1→5)
- ↓ **Snowlight** -2 (5→3)
- ↑ **AsyncRAT** +1 (1→2)
- neu: **ELF:MiraiDownloader-BF [Drp]** (1)
- neu: **ELF:Downloader-BR [Drp]** (1)
- neu: **MalwareX-gen [Pws]** (1)

## Änderungen – 7d-Vergleich

- ↑ **unbekannt** +7 (40→47)
- ↓ **Mirai** -3 (30→27)
- ↑ **VisionBot** +3 (9→12)
- ↑ **Snowlight** +1 (2→3)
- ↑ **AsyncRAT** +1 (1→2)
- neu: **ELF:MiraiDownloader-BF [Drp]** (1)
- neu: **VShell** (1)
- neu: **ELF:Downloader-BR [Drp]** (1)
- neu: **MalwareX-gen [Pws]** (1)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 3.147 MB |
| σ Dateigröße | 12.729 MB |
| Ø Risiko-Score | 54.4/100 |
| Ø Klassifikations-Konfidenz | 58.4% |
| Samples mit VT | 5/101 |
| Samples mit MITRE | 29/101 |
| Eindeutige Familien | 11 |
| Eindeutige Tags | 34 |
| Unbekannte Familien | 3 (3.0%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 04:30 | [d320fab266ee…](https://bazaar.abuse.ch/sample/d320fab266ee5f0d72f59369d617073c835d1b0b9570c86640f755dbfc720989/) | `elf` | unbekannt | 43.2 | – | – | 🌐CA |
| 04:30 | [b39ba0d908f0…](https://bazaar.abuse.ch/sample/b39ba0d908f0c13371b68a9ec790622b00e0dc86583726e7282f3215cf357384/) | `elf` | unbekannt | 43.2 | – | – | 🌐CA |
| 04:24 | [e07710f2f650…](https://bazaar.abuse.ch/sample/e07710f2f65066aeacc68ab356d2ac3dd99e5851f7b9e740a6ecc7e4c31a0798/) | `exe` | unbekannt | 38.9 | – | – | 🇺🇸US |
| 03:59 | [a52dab060f34…](https://bazaar.abuse.ch/sample/a52dab060f34027e44c9198f6780af10cfa4f99183dc1595a23022eb7df1875c/) | `exe` | unbekannt | 80.7 | – | – | 🌐JP |
| 03:42 | [e533eac65df6…](https://bazaar.abuse.ch/sample/e533eac65df6dbe6acf6280da5b0d1906017af764d9c644c408015da2382da6d/) | `elf` | Mirai | 83.7 | – | – | 🇺🇸US |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 15.12.2026 04:40 UTC*