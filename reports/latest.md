# MalwareBazaar – 21.12.2026 04:40 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `9052573ef6bc5a1d9b49…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **18** |
| Höchster Score | **97.4/100** – 88e027b9573ac66a… |
| Häufigste Familie | **unbekannt** (36x) |
| Häufigster Typ | **elf** (59x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 5 Samples |
| MITRE gemappt | 11 Samples |
| Ø Dateigröße | 3.22 MB (σ=4.35) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 59 | 58.4%  ███████████ |
| `exe` | 31 | 30.7%  ██████ |
| `sh` | 3 | 3.0%   |
| `zip` | 2 | 2.0%   |
| `msi` | 2 | 2.0%   |
| `apk` | 2 | 2.0%   |
| `dll` | 1 | 1.0%   |
| `macho` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 36 | 35.6% |
| 2 | VisionBot | 31 | 30.7% |
| 3 | Mirai | 11 | 10.9% |
| 4 | Prometei | 6 | 5.9% |
| 5 | ConnectWise | 5 | 5.0% |
| 6 | RustyStealer | 3 | 3.0% |
| 7 | Hajime | 3 | 3.0% |
| 8 | WannaCry | 1 | 1.0% |
| 9 | Loki | 1 | 1.0% |
| 10 | PrintSpoofer | 1 | 1.0% |
| 11 | Meterpreter | 1 | 1.0% |
| 12 | Snowlight | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Linux-Malware | 46 | 45.5% | 45% |
| Windows-Malware | 27 | 26.7% | 35% |
| Botnet/IoT | 12 | 11.9% | 93% |
| Andere / Unbekannt | 6 | 5.9% | 20% |
| Infostealer | 3 | 3.0% | 75% |
| Trojaner | 3 | 3.0% | 65% |
| Ransomware | 1 | 1.0% | 95% |
| Android-Malware | 1 | 1.0% | 45% |
| Exploit | 1 | 1.0% | 65% |
| RAT | 1 | 1.0% | 75% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 18 | 17.8% |
| 🟠 HOCH | 3 | 3.0% |
| 🟡 MITTEL | 74 | 73.3% |
| 🟢 NIEDRIG | 6 | 5.9% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [88e027b9573ac6…](https://bazaar.abuse.ch/sample/88e027b9573ac66a75a76f3021895b229f58053d47b85d43ccd9b0bd65ce7547/) | WannaCry | Ransomware | **97.4** | 🔴 KRITISCH | – | – | ? |
| [9d5a1f953603ca…](https://bazaar.abuse.ch/sample/9d5a1f953603ca18135aa6a2407dadd3c38aadd30e0c0b0e890dfe9302e413b2/) | Mirai | Botnet/IoT | **84.5** | 🔴 KRITISCH | 6.9% | ⚠️ KAUM ERKANNT | ✗ |
| [2abe75342be195…](https://bazaar.abuse.ch/sample/2abe75342be195fc6133d7dade60e19b685fba88a1e8b6d85af75718ac08d122/) | Mirai | Botnet/IoT | **83.1** | 🔴 KRITISCH | – | – | ? |
| [19d4cccf2b8b3b…](https://bazaar.abuse.ch/sample/19d4cccf2b8b3b02d61cedd89fa966243154f9a01470c198525e922683cfe599/) | Mirai | Botnet/IoT | **82.7** | 🔴 KRITISCH | – | – | ? |
| [b1bdf582cfb8e1…](https://bazaar.abuse.ch/sample/b1bdf582cfb8e1bb24437f3ee088bb1a80542313c5d091d48122ed904b9c98ff/) | Mirai | Botnet/IoT | **82.7** | 🔴 KRITISCH | – | – | ? |
| [06866aa6a423b8…](https://bazaar.abuse.ch/sample/06866aa6a423b81f8a8d2dad9042d622b91105c1d47c94b00f15291cf40124d7/) | Mirai | Botnet/IoT | **82.5** | 🔴 KRITISCH | – | – | ? |
| [2236c893c72949…](https://bazaar.abuse.ch/sample/2236c893c72949649d159775e20c86a541c15a913b348f993aae7d788aa5b2b8/) | Mirai | Botnet/IoT | **82.5** | 🔴 KRITISCH | – | – | ? |
| [f8dcbea035c790…](https://bazaar.abuse.ch/sample/f8dcbea035c790e86262e506264d75705e0620cf7ec9cc5a4d20e0f3ccdd745b/) | Mirai | Botnet/IoT | **82.5** | 🔴 KRITISCH | – | – | ? |
| [89e9f2b6618d3b…](https://bazaar.abuse.ch/sample/89e9f2b6618d3ba5f8a5333c18fe0d3b4af2ee8ffe6767fdde041613ac407e4d/) | Mirai | Botnet/IoT | **82.5** | 🔴 KRITISCH | – | – | ? |
| [f8c982bc9db31b…](https://bazaar.abuse.ch/sample/f8c982bc9db31be0a597bc9fced68be0a6680498700f8602ff3813ed6b3d736f/) | Mirai | Botnet/IoT | **82.4** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.0% Erkennungsrate (6808/8406 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.0% | 6808/8406 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.5% | 6513/8406 |
| 6 | Kaspersky | 75.0% | 6306/8405 |
| 7 | Ad-Aware | 75.0% | 3/4 |
| 8 | Google | 71.2% | 5985/8402 |
| 9 | Rising | 68.6% | 5770/8406 |
| 10 | Varist | 66.0% | 5548/8401 |
| 11 | Tencent | 65.1% | 5326/8180 |
| 12 | Avast | 64.7% | 5433/8402 |
| 13 | AVG | 64.7% | 5433/8401 |
| 14 | Tamiza | 62.8% | 71/113 |
| 15 | huorong | 61.2% | 5135/8397 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 64 | 63.4% |
| 🪟 Windows | 34 | 33.7% |
| 🤖 Android | 2 | 2.0% |
| 🍎 macOS | 1 | 1.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 96 | 95.0% |
| Trojanisierte Software | 2 | 2.0% |
| APK-Sideloading | 2 | 2.0% |
| Exploit / N-Day | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 44 | 43.6% |
| 2 | 🇺🇸 US | 27 | 26.7% |
| 3 | 🇫🇷 FR | 14 | 13.9% |
| 4 | 🇳🇱 NL | 11 | 10.9% |
| 5 | 🇨🇭 CH | 2 | 2.0% |
| 6 | 🌐 MY | 1 | 1.0% |
| 7 | 🇯🇵 JP | 1 | 1.0% |
| 8 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 11 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 11 |
| Lateral Movement | 11 |

<details><summary>9d5a1f953603ca18135a… – Mirai | 🔴 KRITISCH 84.5/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>2abe75342be195fc6133… – Mirai | 🔴 KRITISCH 83.1/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>19d4cccf2b8b3b02d61c… – Mirai | 🔴 KRITISCH 82.7/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>b1bdf582cfb8e1bb2443… – Mirai | 🔴 KRITISCH 82.7/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [92aa755e49e10ece1928…](https://bazaar.abuse.ch/sample/92aa755e49e10ece192816ae5209be7dac385a22ca484bcb1fbee0eec97ca8da/)

- **Familie:** PrintSpoofer
- **Erkannt von:** 25 von 73 Engines (34.2%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Generic.PrintSpoofer.1.FB3CB262
- **VT-Reputation:** 0
- **Microsoft Defender:** ✓ **JA** – `Generic.PrintSpoofer.1.FB3CB262`

**Erkennende Engines (25/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Generic.PrintSpoofer.1.FB3CB262` |
| APEX | `Malicious` |
| AVG | `Win64:MalwareX-gen [Hack]` |
| Arcabit | `Generic.PrintSpoofer.1.FB3CB262` |
| Avast | `Win64:MalwareX-gen [Hack]` |
| Avira | `TR/W64.MalwareX` |
| BitDefender 🛡️ | `Generic.PrintSpoofer.1.FB3CB262` |
| CTX | `exe.unknown.printspoofer` |
| ClamAV | `Win.Malware.Printspoofer-9835534-0` |
| Cynet | `Malicious (score: 99)` |
| ESET-NOD32 | `Win64/HackTool.Agent.X trojan` |
| Elastic | `Windows.Exploit.FakePipe` |
| Emsisoft | `Generic.PrintSpoofer.1.FB3CB262 (B)` |
| F-Secure | `Trojan.TR/W64.MalwareX` |
| GData | `Generic.PrintSpoofer.1.FB3CB262` |
| Kaspersky | `HEUR:Exploit.Multi.Printer.gen` |
| Malwarebytes | `Malware.AI.3010043737` |
| MicroWorld-eScan | `Generic.PrintSpoofer.1.FB3CB262` |
| Microsoft 🛡️ | `HackTool:Win32/SpoofPrnt.A!dha` |
| Rising | `HackTool.PrintSpoofer!1.14E6D (CLASSIC)` |
| SentinelOne | `Static AI - Suspicious PE` |
| Symantec | `ML.Attribute.HighConfidence` |
| VIPRE | `Generic.PrintSpoofer.1.FB3CB262` |
| alibabacloud | `HackTool:Win/Printspoofer` |
| huorong | `HackTool/PrintSpoofer.a` |

### [60595cf0756f61e27e06…](https://bazaar.abuse.ch/sample/60595cf0756f61e27e06c0e5d7bdb36cdd45160ece6e1b4bb20ef05f207e0886/)

- **Familie:** ConnectWise
- **Erkannt von:** 14 von 73 Engines (19.2%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Trojan.Win32.GenusC.IYJ
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (14/73):**

| Engine | Erkannter Name |
|--------|----------------|
| DrWeb | `Program.RemoteAdmin.975` |
| ESET-NOD32 | `Win32/RemoteAdmin.ConnectWiseControl.Q potentially unsafe application` |
| Google | `Detected` |
| Jiangmin | `Trojan.Agent.edgo` |
| Kaspersky | `not-a-virus:HEUR:RemoteAdmin.Win32.ConnectWise.gen` |
| NANO-Antivirus | `Riskware.Win32.RemoteAdmin.ljylbz` |
| SentinelOne | `Static AI - Suspicious PE` |
| Tencent | `Hacktool.Win32.ScreenConnect.16007504` |
| VBA32 | `BScope.Riskware.ConnectWise` |
| Varist | `W32/ConnectWise.AB.gen!Eldorado` |
| VirIT | `Trojan.Win32.GenusC.IYJ` |
| Yandex | `Riskware.RemoteAdmin!O4vT/8AeK2A` |
| Zillya | `Tool.Convagent.Win32.869` |
| huorong | `HackTool/ConnectWiseControl.i` |

### [9d5a1f953603ca18135a…](https://bazaar.abuse.ch/sample/9d5a1f953603ca18135aa6a2407dadd3c38aadd30e0c0b0e890dfe9302e413b2/)

- **Familie:** Mirai
- **Erkannt von:** 5 von 73 Engines (6.9%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** Trojan/Linux.Mirai.ix
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (5/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ESET-NOD32 | `Linux/Mirai.FIL trojan` |
| Google | `Detected` |
| Ikarus | `Trojan.Linux.Agent` |
| Microsoft 🛡️ | `Trojan:Script/Wacatac.C!ml` |
| huorong | `Trojan/Linux.Mirai.ix` |

### [b57d93708b798f62fd45…](https://bazaar.abuse.ch/sample/b57d93708b798f62fd45111a71ff761a1c7e87a3f2893bf47005ce44883c33ca/)

- **Familie:** VisionBot
- **Erkannt von:** 6 von 73 Engines (8.2%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** Linux/DDoS.Agent.JR trojan
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (6/73):**

| Engine | Erkannter Name |
|--------|----------------|
| DrWeb | `Linux.BackDoor.Vision.161` |
| ESET-NOD32 | `Linux/DDoS.Agent.JR trojan` |
| Kaspersky | `HEUR:Trojan.Linux.Agent.zb` |
| Rising | `Backdoor.Mirai/Linux!1.14E0C (CLASSIC)` |
| Tamiza | `Trojan:Linux/IotBotnet.T3` |
| huorong | `Trojan/Linux.Mirai.kx` |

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

- **elf** (60×)
- **exe** (30×)
- **VisionBot** (25×)
- **Mirai** (11×)
- **upx-dec** (8×)
- **upx** (8×)
- **Prometei** (7×)
- **signed** (6×)
- **ConnectWise** (5×)
- **rmm-abuse** (5×)
- **ScreenConnect** (5×)
- **x64** (4×)
- **honeypot** (3×)
- **RustyStealer** (3×)
- **sh** (3×)

## Änderungen – 24h-Vergleich

- ↓ **unbekannt** -4 (40→36)
- ↑ **VisionBot** +23 (8→31)
- ↓ **Mirai** -28 (39→11)
- ↑ **Prometei** +2 (4→6)
- neu: **ConnectWise** (5)
- neu: **RustyStealer** (3)
- ↑ **Hajime** +2 (1→3)
- neu: **Loki** (1)
- neu: **PrintSpoofer** (1)

## Änderungen – 7d-Vergleich

- ↓ **unbekannt** -16 (52→36)
- ↑ **VisionBot** +22 (9→31)
- ↓ **Mirai** -13 (24→11)
- ↑ **Prometei** +1 (5→6)
- ↑ **ConnectWise** +4 (1→5)
- neu: **RustyStealer** (3)
- neu: **Hajime** (3)
- neu: **WannaCry** (1)
- neu: **Loki** (1)
- neu: **PrintSpoofer** (1)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 3.217 MB |
| σ Dateigröße | 4.350 MB |
| Ø Risiko-Score | 47.9/100 |
| Ø Klassifikations-Konfidenz | 49.1% |
| Samples mit VT | 5/101 |
| Samples mit MITRE | 11/101 |
| Eindeutige Familien | 13 |
| Eindeutige Tags | 35 |
| Unbekannte Familien | 6 (5.9%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 04:17 | [84b33e9ea50f…](https://bazaar.abuse.ch/sample/84b33e9ea50f87682ad0d0299131c478672b83258e952216dc366b3c590822a1/) | `elf` | Prometei | 43.0 | – | – | 🇳🇱NL |
| 04:14 | [d523c937e05e…](https://bazaar.abuse.ch/sample/d523c937e05ee91815b84542786ffa2bc2f2056b319933d625d39bfc7b72fef4/) | `zip` | unbekannt | 32.3 | – | – | 🌐CH |
| 04:11 | [78dd3a2b3d38…](https://bazaar.abuse.ch/sample/78dd3a2b3d3858dcadbcefe5b3e0e101929f901eb3116454e60a1572265bfcc4/) | `elf` | unbekannt | 42.9 | – | – | 🇩🇪DE |
| 04:11 | [88e027b9573a…](https://bazaar.abuse.ch/sample/88e027b9573ac66a75a76f3021895b229f58053d47b85d43ccd9b0bd65ce7547/) | `dll` | WannaCry | 97.4 | – | – | 🌐MY |
| 04:01 | [b42da3489c35…](https://bazaar.abuse.ch/sample/b42da3489c35c5cf471ad87f5ba3e86711ba5e8929131c79f4154d52ee301d6b/) | `msi` | ConnectWise | 38.5 | – | – | 🇺🇸US |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 21.12.2026 04:40 UTC*