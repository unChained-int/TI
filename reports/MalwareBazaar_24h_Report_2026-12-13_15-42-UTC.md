# MalwareBazaar – 13.12.2026 15:42 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `dca3fbe174b1693ef8f5…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **45** |
| Höchster Score | **84.1/100** – 2c5dda0164740125… |
| Häufigste Familie | **Mirai** (41x) |
| Häufigster Typ | **elf** (78x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 3 Samples |
| MITRE gemappt | 53 Samples |
| Ø Dateigröße | 5.64 MB (σ=16.47) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 78 | 77.2%  ███████████████ |
| `exe` | 15 | 14.9%  ██ |
| `js` | 3 | 3.0%   |
| `sh` | 2 | 2.0%   |
| `html` | 1 | 1.0%   |
| `dll` | 1 | 1.0%   |
| `macho` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | Mirai | 41 | 40.6% |
| 2 | VisionBot | 27 | 26.7% |
| 3 | unbekannt | 26 | 25.7% |
| 4 | Prometei | 3 | 3.0% |
| 5 | Hajime | 2 | 2.0% |
| 6 | QD:Trojan.GenericKDQ.761EB721E | 1 | 1.0% |
| 7 | ConnectWise | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Botnet/IoT | 43 | 42.6% | 94% |
| Linux-Malware | 35 | 34.7% | 45% |
| Windows-Malware | 13 | 12.9% | 35% |
| Loader | 4 | 4.0% | 75% |
| Trojaner | 3 | 3.0% | 68% |
| Andere / Unbekannt | 3 | 3.0% | 20% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 45 | 44.6% |
| 🟠 HOCH | 5 | 5.0% |
| 🟡 MITTEL | 48 | 47.5% |
| 🟢 NIEDRIG | 3 | 3.0% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [2c5dda01647401…](https://bazaar.abuse.ch/sample/2c5dda0164740125b4fa57b7427863380bbd5628c4b9f1cb94d6261c57790089/) | Mirai | Botnet/IoT | **84.1** | 🔴 KRITISCH | – | – | ? |
| [a6518f0a0c76f8…](https://bazaar.abuse.ch/sample/a6518f0a0c76f829881978da2c84f7bfc732dd36f5c0f84601549128bcb0a24a/) | Mirai | Botnet/IoT | **83.4** | 🔴 KRITISCH | – | – | ? |
| [ce9e0fe2936ce2…](https://bazaar.abuse.ch/sample/ce9e0fe2936ce20a274eb7b4dcd3f94cbd2fc68f60907d6b2fe1d4d5e2f329b6/) | unbekannt | Trojaner | **83.2** | 🔴 KRITISCH | – | – | ? |
| [0a78691714d5ef…](https://bazaar.abuse.ch/sample/0a78691714d5efceaa30006167fda140e6e326f2115a016ee522e1e51d30fc25/) | Mirai | Botnet/IoT | **83.2** | 🔴 KRITISCH | – | – | ? |
| [93aa771f01a6e6…](https://bazaar.abuse.ch/sample/93aa771f01a6e6177316ae38320b913256e2d7c714c3998f4fa4e201016069fd/) | Mirai | Botnet/IoT | **83.1** | 🔴 KRITISCH | – | – | ? |
| [fe2c69a0d341a4…](https://bazaar.abuse.ch/sample/fe2c69a0d341a46789d1c3e259fdd304d965036bc9935a95db9026129bde4767/) | Mirai | Botnet/IoT | **83.1** | 🔴 KRITISCH | – | – | ? |
| [87f35405615b0f…](https://bazaar.abuse.ch/sample/87f35405615b0ffe94b346bf0cd027f09d104eb212be47cc4a2dc058bb669dfe/) | Mirai | Botnet/IoT | **83.1** | 🔴 KRITISCH | – | – | ? |
| [fea0d158f3a683…](https://bazaar.abuse.ch/sample/fea0d158f3a6839133e7cd604d7724ffdfcafed3b7a4baa227b5ba7bc4ea3e4e/) | Mirai | Botnet/IoT | **83.1** | 🔴 KRITISCH | – | – | ? |
| [fe3aa191f1acb4…](https://bazaar.abuse.ch/sample/fe3aa191f1acb44c2500deba2a23a7c566a65b0a24869ef79a6fb1fb6181e540/) | Mirai | Botnet/IoT | **83.1** | 🔴 KRITISCH | – | – | ? |
| [f1f199afb8b014…](https://bazaar.abuse.ch/sample/f1f199afb8b014d05a141db544b3ba286d53c6728859bfe149891604c4c37964/) | Mirai | Botnet/IoT | **83.1** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.1% Erkennungsrate (6742/8314 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.1% | 6742/8314 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.5% | 6442/8314 |
| 6 | Kaspersky | 75.3% | 6259/8313 |
| 7 | Ad-Aware | 75.0% | 3/4 |
| 8 | Google | 71.3% | 5922/8310 |
| 9 | Rising | 68.6% | 5702/8314 |
| 10 | Varist | 66.1% | 5495/8309 |
| 11 | Tencent | 65.3% | 5285/8088 |
| 12 | Avast | 64.8% | 5386/8310 |
| 13 | AVG | 64.8% | 5386/8309 |
| 14 | huorong | 61.2% | 5084/8305 |
| 15 | McAfeeD | 61.1% | 5078/8306 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 80 | 79.2% |
| 🪟 Windows | 16 | 15.8% |
| ❓ Unbekannt | 4 | 4.0% |
| 🍎 macOS | 1 | 1.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 97 | 96.0% |
| Drive-By / Exploit-Kit | 4 | 4.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 54 | 53.5% |
| 2 | 🇨🇭 CH | 13 | 12.9% |
| 3 | 🌐 UZ | 13 | 12.9% |
| 4 | 🇳🇱 NL | 12 | 11.9% |
| 5 | 🇫🇷 FR | 4 | 4.0% |
| 6 | 🇺🇸 US | 2 | 2.0% |
| 7 | 🇯🇵 JP | 1 | 1.0% |
| 8 | 🇪🇸 ES | 1 | 1.0% |
| 9 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 53 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 41 |
| Lateral Movement | 41 |
| Credential Access | 12 |
| Collection | 12 |
| Exfiltration | 12 |

<details><summary>2c5dda0164740125b4fa… – Mirai | 🔴 KRITISCH 84.1/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>a6518f0a0c76f8298819… – Mirai | 🔴 KRITISCH 83.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>0a78691714d5efceaa30… – Mirai | 🔴 KRITISCH 83.2/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>93aa771f01a6e6177316… – Mirai | 🔴 KRITISCH 83.1/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [4f34a91c23543c7af90b…](https://bazaar.abuse.ch/sample/4f34a91c23543c7af90b2243878cad110fb090acbce19ee8148b438e11630629/)

- **Familie:** QD:Trojan.GenericKDQ.761EB721E
- **Erkannt von:** 42 von 73 Engines (57.5%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** QD:Trojan.GenericKDQ.761EB721E8
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `QD:Trojan.GenericKDQ.761EB721E8`

**Erkennende Engines (42/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `QD:Trojan.GenericKDQ.761EB721E8` |
| AVG | `Win64:Evo-gen [Trj]` |
| AhnLab-V3 | `Trojan/Win.Evo-gen.R814114` |
| Antiy-AVL | `Trojan/Win32.GenKryptik` |
| Arcabit | `QD:Trojan.GenericQ.761EB721E8` |
| Avast | `Win64:Evo-gen [Trj]` |
| Avira | `TR/W64.Evo` |
| BitDefender 🛡️ | `QD:Trojan.GenericKDQ.761EB721E8` |
| CAT-QuickHeal | `Trojanpws.Vidar` |
| CTX | `exe.trojan.generic` |
| Cynet | `Malicious (score: 99)` |
| DeepInstinct | `MALICIOUS` |
| DrWeb | `Trojan.PWS.Vidar.632` |
| ESET-NOD32 | `WinGo/Kryptik.AJK trojan` |
| Emsisoft | `QD:Trojan.GenericKDQ.761EB721E8 (B)` |
| F-Secure | `Trojan.TR/W64.Evo` |
| Fortinet | `W64/Vidar.YI!tr` |
| GData | `Win64.Trojan.Agent.O1B01M` |
| Google | `Detected` |
| Ikarus | `Trojan.WinGo.GenKryptik` |
| K7AntiVirus | `Ransomware ( 006ef0d21 )` |
| K7GW | `Ransomware ( 006ef0d21 )` |
| Kaspersky | `Trojan-PSW.Win32.Vidar.mpp` |
| Lionic | `Trojan.Win32.Vidar.i!c` |
| Malwarebytes | `Malware.AI.4262822256` |
| MaxSecure | `Trojan.W32.031226.Evo.a.swat.YR` |
| McAfeeD | `Trojan:Win/Wingo.EBG` |
| MicroWorld-eScan | `QD:Trojan.GenericKDQ.761EB721E8` |
| Microsoft 🛡️ | `Trojan:Win32/Ravartar!rfn` |
| NANO-Antivirus | `Trojan.Win64.Vidar.llgjrc` |
| Paloalto | `generic.ml` |
| Rising | `Stealer.Vidar!8.11173 (TFE:28:vDKLT9sbiTU)` |
| Sangfor | `Infostealer.Win32.Vidar.Vxot` |
| Skyhigh | `Artemis` |
| Sophos | `Mal/Generic-S` |
| Symantec | `Trojan.Gen.MBT` |
| Tamiza | `ML:Win64/Generic.T5` |
| Tencent | `Malware.Win32.Gencirc.10c4ecb9` |
| VIPRE | `QD:Trojan.GenericKDQ.761EB721E8` |
| Varist | `W64/WinGo.J.gen!Eldorado` |
| Webroot | `Win.Trojan.Gen` |
| alibabacloud | `Trojan[stealer]:Multi/Ravartar.Gen` |

### [bd666189786d87c5b874…](https://bazaar.abuse.ch/sample/bd666189786d87c5b874a9459ce0328827c22fd4fed1ff71af17374b805b1bd5/)

- **Familie:** Mirai
- **Erkannt von:** 34 von 73 Engines (46.6%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Gen:Variant.Linux.Mirai.36
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Gen:Variant.Linux.Mirai.36`

**Erkennende Engines (34/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Gen:Variant.Linux.Mirai.36` |
| AVG | `ELF:Mirai-CLQ [Bot]` |
| AhnLab-V3 | `Worm/Linux.Mirai.SE286` |
| Antiy-AVL | `Trojan/Linux.Mirai` |
| Arcabit | `Trojan.Linux.Mirai.36` |
| Avast | `ELF:Mirai-CLQ [Bot]` |
| Avast-Mobile | `ELF:Mirai-COW [Trj]` |
| Avira | `TR/LINUX.Mirai.CLQ` |
| BitDefender 🛡️ | `Gen:Variant.Linux.Mirai.36` |
| CTX | `elf.unknown.mirai` |
| ClamAV | `Unix.Trojan.Mirai-10008934-0` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.Mirai.9853` |
| ESET-NOD32 | `Linux/Mirai.CJR trojan` |
| Elastic | `Linux.Generic.Threat` |
| Emsisoft | `Gen:Variant.Linux.Mirai.36 (B)` |
| F-Secure | `Trojan.TR/LINUX.Mirai.CLQ` |
| GData | `Linux.Trojan.Gafgyt.B` |
| Google | `Detected` |
| Ikarus | `Linux.Bot` |
| Kaspersky | `HEUR:Backdoor.Linux.Mirai.oc` |
| Lionic | `Trojan.ELF.Mirai.4!c` |
| McAfeeD | `Trojan:Linux/Mirai.EQY` |
| MicroWorld-eScan | `Gen:Variant.Linux.Mirai.36` |
| Microsoft 🛡️ | `Backdoor:Linux/Mirai.CC!xp` |
| Rising | `Backdoor.Mirai/Linux!1.11724 (CLASSIC)` |
| Sangfor | `Suspicious.Linux.Save.a` |
| SentinelOne | `Static AI - Malicious ELF` |
| Sophos | `Mal/Generic-S` |
| Tamiza | `Backdoor:Linux/Gafgyt.B` |
| Tencent | `Backdoor.Linux.Mirai.cerra` |
| VIPRE | `Gen:Variant.Linux.Mirai.36` |
| Varist | `E32/Mirai.EN.gen!Camelot` |
| huorong | `Trojan/Linux.Mirai.au!crit` |

### [dca3fbe174b1693ef8f5…](https://bazaar.abuse.ch/sample/dca3fbe174b1693ef8f56558e13ae06ad583fe48711a977e4c44af00fe532000/) ⭐ **WOCHEN-SAMPLE**

- **Familie:** ConnectWise
- **Erkannt von:** 24 von 73 Engines (32.9%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** RemoteTool ( 005d29b61 )
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (24/73):**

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
| Rising | `Hacktool.ConnectWiseControl!8.17790 (CLOUD)` |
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

- **elf** (78×)
- **Mirai** (41×)
- **VisionBot** (22×)
- **Torii** (18×)
- **exe** (15×)
- **upx** (14×)
- **Vidar** (12×)
- **upx-dec** (12×)
- **signed** (6×)
- **exploit-loader** (4×)
- **js** (3×)
- **arm** (3×)
- **Prometei** (3×)
- **ClickFix** (2×)
- **Botnet** (2×)

## Änderungen – 24h-Vergleich

- ↑ **Mirai** +9 (32→41)
- neu: **VisionBot** (27)
- ↓ **unbekannt** -31 (57→26)
- ↓ **Prometei** -4 (7→3)
- neu: **Hajime** (2)
- neu: **QD:Trojan.GenericKDQ.761EB721E** (1)

## Änderungen – 7d-Vergleich

- ↑ **Mirai** +18 (23→41)
- ↑ **VisionBot** +21 (6→27)
- ↓ **unbekannt** -18 (44→26)
- ↓ **Prometei** -2 (5→3)
- neu: **Hajime** (2)
- neu: **QD:Trojan.GenericKDQ.761EB721E** (1)
- ↓ **ConnectWise** -1 (2→1)
- weg: **CoinMiner** (war 2)
- weg: **RemcosRAT** (war 2)
- weg: **Snowlight** (war 3)
- weg: **DDoSAgent** (war 2)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 5.637 MB |
| σ Dateigröße | 16.474 MB |
| Ø Risiko-Score | 60.4/100 |
| Ø Klassifikations-Konfidenz | 65.7% |
| Samples mit VT | 3/101 |
| Samples mit MITRE | 53/101 |
| Eindeutige Familien | 7 |
| Eindeutige Tags | 42 |
| Unbekannte Familien | 3 (3.0%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 15:36 | [3ed908376e4b…](https://bazaar.abuse.ch/sample/3ed908376e4b00915591db284ca65aa6d01132b614c2626bac11f34d4acd4948/) | `js` | unbekannt | 75.0 | – | – | 🇫🇷FR |
| 15:36 | [bbebf01cb122…](https://bazaar.abuse.ch/sample/bbebf01cb12247f4f68abb4f6ded96f4cb9f276d77ed42f45c85c5fc038b71b0/) | `js` | unbekannt | 75.0 | – | – | 🇫🇷FR |
| 15:36 | [0a782226a013…](https://bazaar.abuse.ch/sample/0a782226a0130c2d9747a489c46c7d9702d88da704049c1702b97c24739e3653/) | `js` | unbekannt | 75.0 | – | – | 🇫🇷FR |
| 15:36 | [e755e58b6316…](https://bazaar.abuse.ch/sample/e755e58b631669aa5da26a98bea41b9453119988576b6d883b3dae1c521de814/) | `elf` | unbekannt | 43.3 | – | – | 🇩🇪DE |
| 15:36 | [107857b19ae4…](https://bazaar.abuse.ch/sample/107857b19ae4b107a2f495ffeef787339965277b352c18422a07a10cbe162f6b/) | `html` | unbekannt | 75.0 | – | – | 🇫🇷FR |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 13.12.2026 15:42 UTC*