# MalwareBazaar – 10.12.2026 07:26 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `dca3fbe174b1693ef8f5…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **18** |
| Höchster Score | **89.7/100** – e2b82a9fe3eb0c2a… |
| Häufigste Familie | **unbekannt** (40x) |
| Häufigster Typ | **elf** (70x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 4 Samples |
| MITRE gemappt | 19 Samples |
| Ø Dateigröße | 3.18 MB (σ=3.62) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 70 | 69.3%  █████████████ |
| `exe` | 13 | 12.9%  ██ |
| `apk` | 8 | 7.9%  █ |
| `js` | 5 | 5.0%   |
| `xls` | 1 | 1.0%   |
| `rar` | 1 | 1.0%   |
| `cab` | 1 | 1.0%   |
| `sh` | 1 | 1.0%   |
| `xlsx` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 40 | 39.6% |
| 2 | VisionBot | 26 | 25.7% |
| 3 | Mirai | 15 | 14.9% |
| 4 | Prometei | 9 | 8.9% |
| 5 | AgentTesla | 3 | 3.0% |
| 6 | ConnectWise | 2 | 2.0% |
| 7 | Snowlight | 2 | 2.0% |
| 8 | RemcosRAT | 1 | 1.0% |
| 9 | Hajime | 1 | 1.0% |
| 10 | Formbook | 1 | 1.0% |
| 11 | CVE-2017-0199 | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Linux-Malware | 53 | 52.5% | 45% |
| Botnet/IoT | 15 | 14.9% | 95% |
| Windows-Malware | 10 | 9.9% | 35% |
| Android-Malware | 8 | 7.9% | 45% |
| Skript/Dropper | 4 | 4.0% | 35% |
| Andere / Unbekannt | 3 | 3.0% | 20% |
| RAT | 2 | 2.0% | 85% |
| Trojaner | 2 | 2.0% | 65% |
| Maldoc | 1 | 1.0% | 35% |
| Infostealer | 1 | 1.0% | 95% |
| Exploit | 1 | 1.0% | 65% |
| Loader | 1 | 1.0% | 75% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 18 | 17.8% |
| 🟠 HOCH | 4 | 4.0% |
| 🟡 MITTEL | 76 | 75.2% |
| 🟢 NIEDRIG | 3 | 3.0% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [e2b82a9fe3eb0c…](https://bazaar.abuse.ch/sample/e2b82a9fe3eb0c2a16ff1fe70904a5dee304f23add4250b2df843118b19c58ad/) | RemcosRAT | RAT | **89.7** | 🔴 KRITISCH | – | – | ? |
| [d654c29ff50067…](https://bazaar.abuse.ch/sample/d654c29ff50067473af1d1f7cd395fccc164ec9360e3b2db7fbd9f5f2a219e84/) | Formbook | Infostealer | **89.4** | 🔴 KRITISCH | – | – | ? |
| [ea30b30dbd7339…](https://bazaar.abuse.ch/sample/ea30b30dbd73393c9049d68af8bba71484cfcadac91ab9d93d4ffab75a857b66/) | Mirai | Botnet/IoT | **84.0** | 🔴 KRITISCH | – | – | ? |
| [4b896d3a260de8…](https://bazaar.abuse.ch/sample/4b896d3a260de8d3ea6d282f182a4bf85d5ef088138b9afbfa4f28393da78072/) | Mirai | Botnet/IoT | **83.9** | 🔴 KRITISCH | – | – | ? |
| [7b60cd9f3fb1bc…](https://bazaar.abuse.ch/sample/7b60cd9f3fb1bc44c4b1a4a38305d6090e4552cc0d92f251b9b4a2c310489cd0/) | Mirai | Botnet/IoT | **83.9** | 🔴 KRITISCH | – | – | ? |
| [bf301d0d3eb067…](https://bazaar.abuse.ch/sample/bf301d0d3eb067b5e957e46ab61db948cb24272e54b9e19a377097757cfc0b8a/) | Mirai | Botnet/IoT | **83.9** | 🔴 KRITISCH | – | – | ? |
| [146f87232e870e…](https://bazaar.abuse.ch/sample/146f87232e870edcffb52f0cc57707b556bad10dc25978229af31df581b8d5de/) | Mirai | Botnet/IoT | **83.9** | 🔴 KRITISCH | – | – | ? |
| [34456fa9a9533d…](https://bazaar.abuse.ch/sample/34456fa9a9533de8241968799f09d67fa254752086692546c76b71e99d74af67/) | Mirai | Botnet/IoT | **83.9** | 🔴 KRITISCH | – | – | ? |
| [4bb81e80810c61…](https://bazaar.abuse.ch/sample/4bb81e80810c61325ba0125d191575a2dd73ded3ebdbf2492c77c552d19b4a13/) | Mirai | Botnet/IoT | **83.0** | 🔴 KRITISCH | – | – | ? |
| [7eb57785029b01…](https://bazaar.abuse.ch/sample/7eb57785029b01a4856fcc8606b72a2cc2c24c20f92213f5b07d902f538877ca/) | Mirai | Botnet/IoT | **82.3** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.1% Erkennungsrate (6725/8293 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.1% | 6725/8293 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.5% | 6425/8293 |
| 6 | Kaspersky | 75.3% | 6245/8292 |
| 7 | Ad-Aware | 75.0% | 3/4 |
| 8 | Tamiza | 75.0% | 3/4 |
| 9 | Google | 71.3% | 5907/8289 |
| 10 | Rising | 68.6% | 5690/8293 |
| 11 | Varist | 66.1% | 5481/8288 |
| 12 | Tencent | 65.3% | 5269/8067 |
| 13 | Avast | 64.9% | 5376/8289 |
| 14 | AVG | 64.9% | 5376/8288 |
| 15 | huorong | 61.2% | 5069/8284 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 71 | 70.3% |
| 🪟 Windows | 13 | 12.9% |
| 🤖 Android | 8 | 7.9% |
| ❓ Unbekannt | 6 | 5.9% |
| 📄 Dokument | 2 | 2.0% |
| 📦 Archiv | 1 | 1.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 85 | 84.2% |
| APK-Sideloading | 8 | 7.9% |
| Drive-By / Exploit-Kit | 5 | 5.0% |
| Phishing / E-Mail-Anhang | 2 | 2.0% |
| MaaS-Loader | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 50 | 49.5% |
| 2 | 🇺🇸 US | 15 | 14.9% |
| 3 | 🇫🇷 FR | 11 | 10.9% |
| 4 | 🇸🇬 SG | 8 | 7.9% |
| 5 | 🇧🇷 BR | 6 | 5.9% |
| 6 | 🇳🇱 NL | 4 | 4.0% |
| 7 | 🇨🇭 CH | 4 | 4.0% |
| 8 | 🇷🇺 RU | 1 | 1.0% |
| 9 | 🇯🇵 JP | 1 | 1.0% |
| 10 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 19 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 16 |
| Lateral Movement | 16 |
| Collection | 3 |
| Credential Access | 2 |
| Command and Control | 1 |

<details><summary>e2b82a9fe3eb0c2a16ff… – RemcosRAT | 🔴 KRITISCH 89.7/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>d654c29ff50067473af1… – Formbook | 🔴 KRITISCH 89.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Credential Access | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |
| Collection | [T1005](https://attack.mitre.org/techniques/T1005/) | Data from Local System |

</details>
<details><summary>ea30b30dbd73393c9049… – Mirai | 🔴 KRITISCH 84.0/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>4b896d3a260de8d3ea6d… – Mirai | 🔴 KRITISCH 83.9/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>7b60cd9f3fb1bc44c4b1… – Mirai | 🔴 KRITISCH 83.9/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [2eef1e675c1bbf612440…](https://bazaar.abuse.ch/sample/2eef1e675c1bbf61244030b1407af7f3713fdfcbba3762fef9049b2d13cdc120/)

- **Familie:** Prometei
- **Erkannt von:** 32 von 74 Engines (43.2%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Trojan.Linux.Prometei.118
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Trojan.Linux.Prometei.118`

**Erkennende Engines (32/74):**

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
| Skyhigh | `Prometei!54DC62BA4AFC` |
| Tamiza | `Backdoor:Linux/CoinMiner.T1` |
| Tencent | `Backdoor.Linux.Prometei.c` |
| VIPRE | `Trojan.Linux.Prometei.118` |
| Varist | `E64/PrometeiS.C` |
| huorong | `Trojan/Prometei.c` |

### [418ba83a004678e337bc…](https://bazaar.abuse.ch/sample/418ba83a004678e337bc67e5f84cda111c46631e5b4e6124d7efbf4b869f1858/)

- **Familie:** Mirai
- **Erkannt von:** 25 von 74 Engines (33.8%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:Mirai-CYJ [Trj]
- **VT-Reputation:** -12
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (25/74):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:Mirai-CYJ [Trj]` |
| AhnLab-V3 | `Linux/Mirai.Gen35` |
| Antiy-AVL | `Trojan[Backdoor]/Linux.Mirai` |
| Avast | `ELF:Mirai-CYJ [Trj]` |
| Avira | `EXP/ELF.Mirai.W` |
| ClamAV | `Unix.Trojan.Mirai-9858729-0` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.Mirai.10589` |
| ESET-NOD32 | `Linux/Mirai.CJS trojan` |
| F-Secure | `Exploit.EXP/ELF.Mirai.W` |
| Fortinet | `ELF/Mirai.A!tr` |
| Google | `Detected` |
| Ikarus | `Trojan.Linux.Gafgyt` |
| Kaspersky | `HEUR:Backdoor.Linux.Mirai.b` |
| McAfeeD | `Trojan:Linux/Mirai.EQY` |
| Microsoft 🛡️ | `Trojan:Linux/Mirai.HAV!MTB` |
| Rising | `Backdoor.Mirai/Linux!1.144FF (CLASSIC)` |
| Sangfor | `Suspicious.Linux.Save.a` |
| SentinelOne | `Static AI - Malicious ELF` |
| Sophos | `Linux/DDoS-CI` |
| Tamiza | `Backdoor:Linux/VPNFilter.A` |
| Tencent | `Backdoor.Linux.Mirai.bktra` |
| Varist | `E32/Mirai.DO.gen!Eldorado` |
| ZoneAlarm | `Linux/DDoS-CI` |
| huorong | `Trojan/Linux.Mirai.l` |

### [829a8264136f9ce07517…](https://bazaar.abuse.ch/sample/829a8264136f9ce0751784f3c3ea0b4b56a024f3c22f4ab6f625b8dbda3c4df3/)

- **Familie:** CVE-2017-0199
- **Erkannt von:** 25 von 74 Engines (33.8%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Exploit.CVE-2017-0199.04.Gen
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Exploit.CVE-2017-0199.04.Gen`

**Erkennende Engines (25/74):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Exploit.CVE-2017-0199.04.Gen` |
| AhnLab-V3 | `Downloader/XLS.Agent.XG127` |
| Arcabit | `Exploit.CVE-2017-0199.04.Gen` |
| BitDefender 🛡️ | `Exploit.CVE-2017-0199.04.Gen` |
| CTX | `xls.exploit-kit.cve-2017-0199` |
| ESET-NOD32 | `probably Win32/Exploit.CVE-2017-0199.C trojan` |
| Emsisoft | `Exploit.CVE-2017-0199.04.Gen (B)` |
| Fortinet | `MSExcel/CVE_2017_0199.DD!exploit` |
| GData | `Exploit.CVE-2017-0199.04.Gen` |
| Ikarus | `Exploit.CVE-2017-0199` |
| Kaspersky | `HEUR:Trojan.OLE2.UrcBadur.genw` |
| Lionic | `Trojan.MSExcel.UrcBadur.4!c` |
| McAfeeD | `Trojan:Office/Downloader.LK!1` |
| MicroWorld-eScan | `Exploit.CVE-2017-0199.04.Gen` |
| Rising | `Exploit.CVE-2017-0199!1.E43C (CLASSIC)` |
| SentinelOne | `Static AI - Suspicious OLE` |
| Symantec | `Trojan.Gen.NPE` |
| TACHYON | `Downloader/W97.CVE-2017-0199` |
| Tamiza | `Exploit:O97M/OleUrlMoniker.T3` |
| Tencent | `Win32.Trojan.Urcbadur.Gajl` |
| TrendMicro | `TROJ_GEN.F04IE00L926` |
| TrendMicro-HouseCall | `HEUR_CVE170199.L` |
| VIPRE | `Exploit.CVE-2017-0199.04.Gen` |
| Varist | `CVE-2017-0199.A.gen!Camelot` |
| alibabacloud | `Exploit:Win/CVE-2017-0199.C` |

### [dca3fbe174b1693ef8f5…](https://bazaar.abuse.ch/sample/dca3fbe174b1693ef8f56558e13ae06ad583fe48711a977e4c44af00fe532000/) ⭐ **WOCHEN-SAMPLE**

- **Familie:** ConnectWise
- **Erkannt von:** 18 von 74 Engines (24.3%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Riskware.Win32.ConnectWise.1!c
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (18/74):**

| Engine | Erkannter Name |
|--------|----------------|
| Cylance | `Unsafe` |
| DeepInstinct | `MALICIOUS` |
| DrWeb | `Program.RemoteAdmin.975` |
| ESET-NOD32 | `Win32/RemoteAdmin.ConnectWiseControl.Q potentially unsafe application` |
| Google | `Detected` |
| Jiangmin | `Trojan.Agent.edgo` |
| Kaspersky | `not-a-virus:HEUR:RemoteAdmin.Win32.ConnectWise.gen` |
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
| huorong | `HackTool/ConnectWiseControl.i` |


## Top Tags

- **elf** (70×)
- **VisionBot** (20×)
- **upx-dec** (13×)
- **upx** (13×)
- **exe** (12×)
- **Prometei** (9×)
- **Mirai** (9×)
- **signed** (9×)
- **apk** (8×)
- **bankbot** (7×)
- **hqwar** (7×)
- **longkong** (7×)
- **mirai** (6×)
- **Torii** (6×)
- **honeypot** (6×)

## Änderungen – 24h-Vergleich

- ↑ **unbekannt** +13 (27→40)
- ↑ **VisionBot** +14 (12→26)
- ↓ **Mirai** -19 (34→15)
- ↑ **Prometei** +8 (1→9)
- neu: **AgentTesla** (3)
- ↓ **ConnectWise** -4 (6→2)
- neu: **Snowlight** (2)
- neu: **RemcosRAT** (1)
- neu: **Hajime** (1)
- neu: **Formbook** (1)
- weg: **SilentNet** (war 7)
- weg: **ValleyRAT** (war 5)
- weg: **njrat** (war 3)
- weg: **Ngioweb** (war 2)
- weg: **KongTuke** (war 2)

## Änderungen – 7d-Vergleich

- ↓ **unbekannt** -9 (49→40)
- ↑ **VisionBot** +23 (3→26)
- ↓ **Mirai** -1 (16→15)
- ↑ **Prometei** +6 (3→9)
- neu: **AgentTesla** (3)
- ↓ **Snowlight** -1 (3→2)
- neu: **RemcosRAT** (1)
- neu: **Hajime** (1)
- neu: **Formbook** (1)
- weg: **njrat** (war 2)
- weg: **VShell** (war 7)
- weg: **SalatStealer** (war 2)
- weg: **CoinMiner** (war 2)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 3.181 MB |
| σ Dateigröße | 3.625 MB |
| Ø Risiko-Score | 49.8/100 |
| Ø Klassifikations-Konfidenz | 52.4% |
| Samples mit VT | 4/101 |
| Samples mit MITRE | 19/101 |
| Eindeutige Familien | 11 |
| Eindeutige Tags | 51 |
| Unbekannte Familien | 3 (3.0%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 07:24 | [0ff01efc2619…](https://bazaar.abuse.ch/sample/0ff01efc2619692d496d64d2e4b735d07dfbe6f8322e08e0617d7653726949ec/) | `elf` | unbekannt | 43.3 | – | – | 🇩🇪DE |
| 07:24 | [2eebdf201e72…](https://bazaar.abuse.ch/sample/2eebdf201e72c91645818484ad6832c7a9b281561e56ce95a49e86157f82182d/) | `elf` | unbekannt | 43.3 | – | – | 🇩🇪DE |
| 07:24 | [5d4fc3968a7c…](https://bazaar.abuse.ch/sample/5d4fc3968a7cc95db98ca212d6f870f8396039dc57947f233c3379615322f0d7/) | `elf` | unbekannt | 43.3 | – | – | 🇩🇪DE |
| 07:23 | [dcd4cabd5ec4…](https://bazaar.abuse.ch/sample/dcd4cabd5ec4fc07108e6c20ec3f0b684794409d7c9e0ed694dcbf0757ff8b9e/) | `elf` | unbekannt | 43.3 | – | – | 🌐SG |
| 07:22 | [7099a7ec783f…](https://bazaar.abuse.ch/sample/7099a7ec783fa5fca29dea06a21091475855fef040d629c72a45c3e964660585/) | `elf` | unbekannt | 43.3 | – | – | 🇳🇱NL |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 10.12.2026 07:26 UTC*