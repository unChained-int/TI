# MalwareBazaar – 14.12.2026 06:11 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `dca3fbe174b1693ef8f5…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **35** |
| Höchster Score | **89.7/100** – 93c4f398947e1f26… |
| Häufigste Familie | **unbekannt** (52x) |
| Häufigster Typ | **elf** (67x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 5 Samples |
| MITRE gemappt | 33 Samples |
| Ø Dateigröße | 2.17 MB (σ=3.46) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 67 | 66.3%  █████████████ |
| `exe` | 21 | 20.8%  ████ |
| `macho` | 3 | 3.0%   |
| `sh` | 2 | 2.0%   |
| `js` | 2 | 2.0%   |
| `dll` | 1 | 1.0%   |
| `img` | 1 | 1.0%   |
| `zip` | 1 | 1.0%   |
| `gz` | 1 | 1.0%   |
| `apk` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 52 | 51.5% |
| 2 | Mirai | 29 | 28.7% |
| 3 | VisionBot | 6 | 5.9% |
| 4 | Snowlight | 5 | 5.0% |
| 5 | ConnectWise | 3 | 3.0% |
| 6 | Gafgyt | 1 | 1.0% |
| 7 | Prometei | 1 | 1.0% |
| 8 | Formbook | 1 | 1.0% |
| 9 | Linux.Generic.Threat | 1 | 1.0% |
| 10 | VShell | 1 | 1.0% |
| 11 | AsyncRAT | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Linux-Malware | 35 | 34.7% | 45% |
| Botnet/IoT | 32 | 31.7% | 94% |
| Windows-Malware | 20 | 19.8% | 35% |
| Andere / Unbekannt | 6 | 5.9% | 20% |
| Loader | 3 | 3.0% | 72% |
| Infostealer | 2 | 2.0% | 85% |
| Cryptominer | 1 | 1.0% | 75% |
| RAT | 1 | 1.0% | 95% |
| Trojaner | 1 | 1.0% | 65% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 35 | 34.7% |
| 🟠 HOCH | 6 | 5.9% |
| 🟡 MITTEL | 54 | 53.5% |
| 🟢 NIEDRIG | 6 | 5.9% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [93c4f398947e1f…](https://bazaar.abuse.ch/sample/93c4f398947e1f262b06ca1d04d53f3f9405aa939de0842f1671eb90ae642c0d/) | Formbook | Infostealer | **89.7** | 🔴 KRITISCH | – | – | ? |
| [5dc420a3c8b5f2…](https://bazaar.abuse.ch/sample/5dc420a3c8b5f2f50e1859b8d2177f172a062ea572802d6d243903f4206934a1/) | AsyncRAT | RAT | **86.5** | 🔴 KRITISCH | – | – | ? |
| [75af93c4024234…](https://bazaar.abuse.ch/sample/75af93c40242340a54548107e4d7a886622482e478f8630a3ec209196a5dac60/) | Mirai | Botnet/IoT | **84.5** | 🔴 KRITISCH | – | – | ? |
| [1135b0e3990bac…](https://bazaar.abuse.ch/sample/1135b0e3990bace99e59a56eaad9ede253d83c601d77b62d277ab3e53084cd90/) | Mirai | Botnet/IoT | **84.5** | 🔴 KRITISCH | – | – | ? |
| [7c976cd5974ffd…](https://bazaar.abuse.ch/sample/7c976cd5974ffd71ff8dabce5aa413087a4dae0da4923a7cef28617841814580/) | Mirai | Botnet/IoT | **84.5** | 🔴 KRITISCH | – | – | ? |
| [e2ddcef930a483…](https://bazaar.abuse.ch/sample/e2ddcef930a483213196a7aa97da52ef8c9e9af6aa0fa0132e50863af0ceff17/) | Mirai | Botnet/IoT | **84.5** | 🔴 KRITISCH | – | – | ? |
| [ef30f7d9c99a6f…](https://bazaar.abuse.ch/sample/ef30f7d9c99a6ff6c66ca0075ff5e1ed209fb8bcc24b946278570e17eab969bb/) | Mirai | Botnet/IoT | **84.5** | 🔴 KRITISCH | – | – | ? |
| [8ae211189ef635…](https://bazaar.abuse.ch/sample/8ae211189ef635a136b8826f62d2ec8101064def0f60c46a900b22788fc961aa/) | Gafgyt | Botnet/IoT | **84.5** | 🔴 KRITISCH | – | – | ? |
| [777cb0a3f38304…](https://bazaar.abuse.ch/sample/777cb0a3f383046efa2b9c407906412ad88320a3b173ae8ed1e61ef1398e644d/) | Mirai | Botnet/IoT | **84.5** | 🔴 KRITISCH | – | – | ? |
| [dff997dadae673…](https://bazaar.abuse.ch/sample/dff997dadae6731b44498b4e0d9f98f1fa5f5009ff63c90e29758c56bad5f355/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.1% Erkennungsrate (6746/8319 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.1% | 6746/8319 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.5% | 6445/8319 |
| 6 | Kaspersky | 75.3% | 6262/8318 |
| 7 | Ad-Aware | 75.0% | 3/4 |
| 8 | Google | 71.3% | 5927/8315 |
| 9 | Rising | 68.6% | 5704/8319 |
| 10 | Varist | 66.1% | 5498/8314 |
| 11 | Tencent | 65.3% | 5288/8093 |
| 12 | Avast | 64.8% | 5388/8315 |
| 13 | AVG | 64.8% | 5388/8314 |
| 14 | huorong | 61.2% | 5087/8310 |
| 15 | McAfeeD | 61.1% | 5079/8311 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 71 | 70.3% |
| 🪟 Windows | 22 | 21.8% |
| ❓ Unbekannt | 3 | 3.0% |
| 🍎 macOS | 3 | 3.0% |
| 📦 Archiv | 1 | 1.0% |
| 🤖 Android | 1 | 1.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 95 | 94.1% |
| Drive-By / Exploit-Kit | 2 | 2.0% |
| MaaS-Loader | 2 | 2.0% |
| APK-Sideloading | 1 | 1.0% |
| Trojanisierte Software | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇺🇸 US | 34 | 33.7% |
| 2 | 🇩🇪 DE | 29 | 28.7% |
| 3 | 🇨🇦 CA | 12 | 11.9% |
| 4 | 🇫🇷 FR | 11 | 10.9% |
| 5 | 🇳🇱 NL | 10 | 9.9% |
| 6 | 🇮🇩 ID | 2 | 2.0% |
| 7 | 🇨🇭 CH | 2 | 2.0% |
| 8 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 33 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 30 |
| Lateral Movement | 30 |
| Impact | 1 |
| Credential Access | 1 |
| Collection | 1 |
| Command and Control | 1 |
| Execution | 1 |

<details><summary>93c4f398947e1f262b06… – Formbook | 🔴 KRITISCH 89.7/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Credential Access | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |
| Collection | [T1005](https://attack.mitre.org/techniques/T1005/) | Data from Local System |

</details>
<details><summary>5dc420a3c8b5f2f50e18… – AsyncRAT | 🔴 KRITISCH 86.5/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Execution | [T1059](https://attack.mitre.org/techniques/T1059/) | Command and Scripting Interpreter |

</details>
<details><summary>75af93c40242340a5454… – Mirai | 🔴 KRITISCH 84.5/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>1135b0e3990bace99e59… – Mirai | 🔴 KRITISCH 84.5/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>7c976cd5974ffd71ff8d… – Mirai | 🔴 KRITISCH 84.5/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [2c15d18146a64808487b…](https://bazaar.abuse.ch/sample/2c15d18146a64808487b9e13715029e3be86cf5ce86fc5ca3c65aea50865997f/)

- **Familie:** Mirai
- **Erkannt von:** 33 von 73 Engines (45.2%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Linux/Mirai-FROZ!80FE319E4F47
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (33/73):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:Agent-AYQ [Trj]` |
| AhnLab-V3 | `Linux/Mirai05.Exp` |
| Antiy-AVL | `Trojan[Backdoor]/Linux.Mirai` |
| Avast | `ELF:Agent-AYQ [Trj]` |
| Avast-Mobile | `ELF:Gafgyt-KS [Trj]` |
| Avira | `TR/LINUX.Agent.AYQ` |
| ClamAV | `Unix.Dropper.Mirai-7136288-0` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.Mirai.10808` |
| ESET-NOD32 | `Linux/Mirai.DKV trojan` |
| Elastic | `Linux.Trojan.Gafgyt` |
| F-Secure | `Trojan.TR/LINUX.Agent.AYQ` |
| Fortinet | `ELF/Mirai.DKV!tr` |
| Google | `Detected` |
| Ikarus | `Trojan.Linux.Mirai` |
| Kaspersky | `HEUR:Backdoor.Linux.Mirai.b` |
| MaxSecure | `linux.gafgyt.181120.a.YR` |
| McAfeeD | `Trojan:Linux/Mirai.EQQ` |
| Microsoft 🛡️ | `Backdoor:Linux/Gafgyt.P!MTB` |
| Rising | `Backdoor.Mirai/Linux!1.14387 (CLASSIC)` |
| Sangfor | `Suspicious.Linux.Save.a` |
| SentinelOne | `Static AI - Malicious ELF` |
| Skyhigh | `Linux/Mirai-FROZ!80FE319E4F47` |
| Sophos | `Linux/DDoS-FP` |
| Symantec | `Linux.Mirai!g2` |
| Tamiza | `Backdoor:Linux/Gafgyt.A` |
| Tencent | `Backdoor.Linux.Mirai.wbc` |
| TrellixENS | `Linux/Mirai-FROZ!80FE319E4F47` |
| TrendMicro | `Backdoor.Linux.BASHLITE.SMJC11` |
| TrendMicro-HouseCall | `Backdoor.Linux.BASHLITE.SMJC11` |
| Varist | `E32/Mirai.DJ.gen!Camelot` |
| ZoneAlarm | `Linux/DDoS-FP` |
| huorong | `Trojan/Linux.Mirai.w!crit` |

### [ec77e2dcf1fb59d709a8…](https://bazaar.abuse.ch/sample/ec77e2dcf1fb59d709a844c76b097642240d57faddb53a0d23429a8b741bac05/)

- **Familie:** Linux.Generic.Threat
- **Erkannt von:** 3 von 73 Engines (4.1%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** Linux.Generic.Threat
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (3/73):**

| Engine | Erkannter Name |
|--------|----------------|
| Elastic | `Linux.Generic.Threat` |
| Google | `Detected` |
| Ikarus | `HTML.Bitrep` |

### [e5299b214a70a7628e8c…](https://bazaar.abuse.ch/sample/e5299b214a70a7628e8c6d048f55eca7b1a32007d3d9d39c452cc72070c8ed4d/)

- **Familie:** Mirai
- **Erkannt von:** 16 von 73 Engines (21.9%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Trojan.Linux.Mirai.39504410
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Trojan.Linux.Mirai.39504410`

**Erkennende Engines (16/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Trojan.Linux.Mirai.39504410` |
| Antiy-AVL | `Trojan[Downloader]/Linux.Mirai` |
| Arcabit | `Trojan.Linux.Mirai.D25ACA1A` |
| BitDefender 🛡️ | `Trojan.Linux.Mirai.39504410` |
| CTX | `elf.trojan.mirai` |
| DrWeb | `Linux.DownLoader.507` |
| Elastic | `Linux.Generic.Threat` |
| Emsisoft | `Trojan.Linux.Mirai.39504410 (B)` |
| GData | `Trojan.Linux.Mirai.39504410` |
| Google | `Detected` |
| Ikarus | `Trojan-Downloader.Linux.Mirai` |
| MicroWorld-eScan | `Trojan.Linux.Mirai.39504410` |
| Microsoft 🛡️ | `Backdoor:Linux/Mirai.HE!MTB` |
| Tamiza | `ML:Linux/Generic.T5` |
| VIPRE | `Trojan.Linux.Mirai.39504410` |
| alibabacloud | `DDoS:Linux/Mirai.HA8PHU` |

### [66edce01b78d3cd83a66…](https://bazaar.abuse.ch/sample/66edce01b78d3cd83a662f147d33fc16d392056613c4668c7c08222426a6f02a/)

- **Familie:** Snowlight
- **Erkannt von:** 28 von 73 Engines (38.4%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Downloader-FCSM!F68BA9F6CD2E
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
| Skyhigh | `Downloader-FCSM!F68BA9F6CD2E` |
| Sophos | `Linux/Dldr-WW` |
| Tamiza | `Backdoor:Linux/VShell.T1` |
| Tencent | `Trojan.Linux.Downloader.cbh` |
| TrellixENS | `Downloader-FCSM!F68BA9F6CD2E` |
| Varist | `E32/Agent.BE.gen!Eldorado` |
| ZoneAlarm | `Linux/Dldr-WW` |
| alibabacloud | `Backdoor:Linux/Vshell.client.A` |
| huorong | `TrojanDownloader/Linux.Agent.ab!crit` |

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

- **elf** (65×)
- **Mirai** (22×)
- **exe** (20×)
- **arm** (13×)
- **Torii** (11×)
- **honeypot** (10×)
- **upx-dec** (9×)
- **upx** (9×)
- **gafgyt** (8×)
- **mirai** (8×)
- **cowrie** (7×)
- **iot** (6×)
- **Snowlight** (5×)
- **Gafgyt** (4×)
- **VisionBot** (4×)

## Änderungen – 24h-Vergleich

- ↑ **unbekannt** +26 (26→52)
- ↓ **Mirai** -12 (41→29)
- ↓ **VisionBot** -21 (27→6)
- neu: **Snowlight** (5)
- ↑ **ConnectWise** +2 (1→3)
- neu: **Gafgyt** (1)
- ↓ **Prometei** -2 (3→1)
- neu: **Formbook** (1)
- neu: **Linux.Generic.Threat** (1)
- neu: **VShell** (1)
- weg: **Hajime** (war 2)

## Änderungen – 7d-Vergleich

- ↑ **unbekannt** +12 (40→52)
- ↑ **Mirai** +2 (27→29)
- ↓ **VisionBot** -3 (9→6)
- ↑ **Snowlight** +3 (2→5)
- neu: **Gafgyt** (1)
- ↓ **Prometei** -4 (5→1)
- neu: **Linux.Generic.Threat** (1)
- neu: **VShell** (1)
- weg: **DDoSAgent** (war 2)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 2.166 MB |
| σ Dateigröße | 3.464 MB |
| Ø Risiko-Score | 56.0/100 |
| Ø Klassifikations-Konfidenz | 59.6% |
| Samples mit VT | 5/101 |
| Samples mit MITRE | 33/101 |
| Eindeutige Familien | 11 |
| Eindeutige Tags | 57 |
| Unbekannte Familien | 6 (5.9%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 06:08 | [8c73bca029b2…](https://bazaar.abuse.ch/sample/8c73bca029b2325d04d3232ec419cf974f14bff750e3d8f5d1d9d898a46a7ff0/) | `elf` | unbekannt | 43.3 | – | – | 🇳🇱NL |
| 06:08 | [9c1372716118…](https://bazaar.abuse.ch/sample/9c137271611894b0ee0a56832a1026379d285e76be1bd29b24507e11d1329938/) | `elf` | unbekannt | 43.3 | – | – | 🇩🇪DE |
| 06:08 | [455ee64a23b7…](https://bazaar.abuse.ch/sample/455ee64a23b7e1146ffffec7cbf010b6a9dda8b86293752059369e320208cfcd/) | `sh` | unbekannt | 32.7 | – | – | 🇩🇪DE |
| 06:07 | [75af93c40242…](https://bazaar.abuse.ch/sample/75af93c40242340a54548107e4d7a886622482e478f8630a3ec209196a5dac60/) | `elf` | Mirai | 84.5 | – | – | 🇩🇪DE |
| 06:07 | [44bc427c6024…](https://bazaar.abuse.ch/sample/44bc427c6024f3eaa78717f16d7cb2a48700434879167944fc54ed43a1667e24/) | `elf` | unbekannt | 43.3 | – | – | 🇩🇪DE |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 14.12.2026 06:11 UTC*