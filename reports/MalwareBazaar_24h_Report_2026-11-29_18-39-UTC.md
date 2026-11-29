# MalwareBazaar – 29.11.2026 18:39 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `c7937a0589cfc76c51ef…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **69** |
| Höchster Score | **96.6/100** – 6ab984760bee9528… |
| Häufigste Familie | **Mirai** (51x) |
| Häufigster Typ | **elf** (69x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 5 Samples |
| MITRE gemappt | 52 Samples |
| Ø Dateigröße | 9.76 MB (σ=28.73) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 69 | 68.3%  █████████████ |
| `exe` | 18 | 17.8%  ███ |
| `sh` | 5 | 5.0%   |
| `jar` | 2 | 2.0%   |
| `apk` | 2 | 2.0%   |
| `zip` | 1 | 1.0%   |
| `msi` | 1 | 1.0%   |
| `bat` | 1 | 1.0%   |
| `macho` | 1 | 1.0%   |
| `vhdx` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | Mirai | 51 | 50.5% |
| 2 | unbekannt | 21 | 20.8% |
| 3 | Prometei | 14 | 13.9% |
| 4 | WannaCry | 3 | 3.0% |
| 5 | RustyStealer | 2 | 2.0% |
| 6 | VShell | 2 | 2.0% |
| 7 | Gh0stRAT | 1 | 1.0% |
| 8 | ValleyRAT | 1 | 1.0% |
| 9 | SilentNet | 1 | 1.0% |
| 10 | MalwareX-gen [Pws] | 1 | 1.0% |
| 11 | AMOS | 1 | 1.0% |
| 12 | WARDENStealer | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Botnet/IoT | 51 | 50.5% | 95% |
| Linux-Malware | 17 | 16.8% | 45% |
| RAT | 7 | 6.9% | 75% |
| Andere / Unbekannt | 5 | 5.0% | 20% |
| Infostealer | 5 | 5.0% | 83% |
| Windows-Malware | 4 | 4.0% | 35% |
| Trojaner | 4 | 4.0% | 65% |
| Ransomware | 3 | 3.0% | 95% |
| Backdoor | 2 | 2.0% | 85% |
| Android-Malware | 2 | 2.0% | 45% |
| Skript/Dropper | 1 | 1.0% | 35% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 69 | 68.3% |
| 🟠 HOCH | 3 | 3.0% |
| 🟡 MITTEL | 24 | 23.8% |
| 🟢 NIEDRIG | 5 | 5.0% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [6ab984760bee95…](https://bazaar.abuse.ch/sample/6ab984760bee9528e3ef886994792fb347d608c1531f9db48c6869612637ceaf/) | WannaCry | Ransomware | **96.6** | 🔴 KRITISCH | – | – | ? |
| [bdc7c423ac02fb…](https://bazaar.abuse.ch/sample/bdc7c423ac02fbeddea15634b0eb3c95fa79b56545f910ee0ff9058955f57219/) | WannaCry | Ransomware | **93.8** | 🔴 KRITISCH | – | – | ? |
| [145b4f8673051f…](https://bazaar.abuse.ch/sample/145b4f8673051f38bd20ca4a90c04c7ee4712d6e83fc7fa9d43d1c4a63be532b/) | Gh0stRAT | Backdoor | **92.5** | 🔴 KRITISCH | – | – | ? |
| [7cb420d5003d82…](https://bazaar.abuse.ch/sample/7cb420d5003d8267f1f61f4e0da25671f608211ad8850eb9ffa3d7203c29384a/) | AMOS | Infostealer | **86.6** | 🔴 KRITISCH | – | – | ? |
| [1fe691b456de4e…](https://bazaar.abuse.ch/sample/1fe691b456de4e084213b5ca52ec760c2e5302246bd8dba822d468cbf9ca6d29/) | Vidar | Infostealer | **86.2** | 🔴 KRITISCH | – | – | ? |
| [69a93d2fdd473f…](https://bazaar.abuse.ch/sample/69a93d2fdd473fb2b1fda37c3ea50a5de8629af6f422b415ff700766a8dcf38b/) | Mirai | Botnet/IoT | **84.5** | 🔴 KRITISCH | – | – | ? |
| [1c69de2edc8531…](https://bazaar.abuse.ch/sample/1c69de2edc85315ff9039f3067804653c8022774c3c73aac39ff09bc0f70821f/) | Mirai | Botnet/IoT | **84.5** | 🔴 KRITISCH | – | – | ? |
| [6dd6f54aff72c4…](https://bazaar.abuse.ch/sample/6dd6f54aff72c43f1de9948b28cf73a1455c33f9073ffb284ac655e2f29f4d08/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [3b2eb1dfee448f…](https://bazaar.abuse.ch/sample/3b2eb1dfee448fda0b8a191c768dac174d8695d0cb1323da234a966c1283c11e/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [cc894ab3390b7c…](https://bazaar.abuse.ch/sample/cc894ab3390b7ce534989e87897da89f5ef2e8f55d714fbb9b497ef23e43674a/) | Mirai | Botnet/IoT | **84.3** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.2% Erkennungsrate (6654/8193 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.0% | 23/25 |
| 2 | Microsoft 🛡️ | 81.2% | 6654/8193 |
| 3 | McAfee-GW-Edition | 80.0% | 4/5 |
| 4 | MAX | 80.0% | 8/10 |
| 5 | ESET-NOD32 | 77.5% | 6352/8193 |
| 6 | Kaspersky | 75.5% | 6182/8192 |
| 7 | Ad-Aware | 75.0% | 3/4 |
| 8 | Google | 71.3% | 5840/8189 |
| 9 | Rising | 68.7% | 5628/8193 |
| 10 | Varist | 66.2% | 5417/8188 |
| 11 | Tencent | 65.3% | 5205/7967 |
| 12 | Avast | 65.1% | 5332/8189 |
| 13 | AVG | 65.1% | 5332/8188 |
| 14 | McAfeeD | 61.3% | 5016/8185 |
| 15 | huorong | 61.1% | 5002/8185 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 76 | 75.2% |
| 🪟 Windows | 18 | 17.8% |
| ❓ Unbekannt | 3 | 3.0% |
| 🤖 Android | 2 | 2.0% |
| 📦 Archiv | 1 | 1.0% |
| 🍎 macOS | 1 | 1.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 92 | 91.1% |
| MaaS-Loader | 3 | 3.0% |
| Exploit / N-Day | 3 | 3.0% |
| APK-Sideloading | 2 | 2.0% |
| Trojanisierte Software | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 67 | 66.3% |
| 2 | 🇺🇸 US | 16 | 15.8% |
| 3 | 🇯🇵 JP | 7 | 6.9% |
| 4 | 🇭🇺 HU | 3 | 3.0% |
| 5 | 🇨🇦 CA | 2 | 2.0% |
| 6 | 🇳🇱 NL | 1 | 1.0% |
| 7 | 🇧🇷 BR | 1 | 1.0% |
| 8 | 🇷🇴 RO | 1 | 1.0% |
| 9 | 🇫🇷 FR | 1 | 1.0% |
| 10 | 🇪🇸 ES | 1 | 1.0% |
| 11 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 52 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 51 |
| Lateral Movement | 51 |
| Credential Access | 1 |
| Collection | 1 |
| Exfiltration | 1 |

<details><summary>1fe691b456de4e084213… – Vidar | 🔴 KRITISCH 86.2/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Credential Access | [T1555](https://attack.mitre.org/techniques/T1555/) | Credentials from Password Stores |
| Collection | [T1005](https://attack.mitre.org/techniques/T1005/) | Data from Local System |
| Exfiltration | [T1041](https://attack.mitre.org/techniques/T1041/) | Exfiltration Over C2 Channel |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [ceb5cba7a719cca84e1e…](https://bazaar.abuse.ch/sample/ceb5cba7a719cca84e1e353cd13d54822228bb0e9f357ed43c182934c33dbfa0/)

- **Familie:** Prometei
- **Erkannt von:** 20 von 72 Engines (27.8%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Trojan.Linux.Prometei.12
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Trojan.Linux.Prometei.12`

**Erkennende Engines (20/72):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Trojan.Linux.Prometei.12` |
| Arcabit | `Trojan.Linux.Prometei.12` |
| BitDefender 🛡️ | `Trojan.Linux.Prometei.12` |
| CTX | `elf.trojan.prometei` |
| ClamAV | `Unix.Trojan.Prometei-10045451-0` |
| DrWeb | `Linux.BackDoor.Prometei.12` |
| ESET-NOD32 | `Linux/Prometei.B trojan` |
| Emsisoft | `Trojan.Linux.Prometei.12 (B)` |
| GData | `Trojan.Linux.Prometei.12` |
| Google | `Detected` |
| Ikarus | `Trojan.Linux.Prometei` |
| Kaspersky | `HEUR:Backdoor.Linux.Prometei.a` |
| MicroWorld-eScan | `Trojan.Linux.Prometei.12` |
| Microsoft 🛡️ | `Trojan:Linux/Coinminer.B` |
| Rising | `Backdoor.Prometei/Linux!1.DBE7 (CLASSIC)` |
| SentinelOne | `Static AI - Suspicious ELF` |
| Tencent | `Backdoor.Linux.Prometei.c` |
| VIPRE | `Trojan.Linux.Prometei.12` |
| Varist | `E64/Prometei.AD` |
| huorong | `Trojan/Prometei.c` |

### [6e62da66ea3632f7bd6d…](https://bazaar.abuse.ch/sample/6e62da66ea3632f7bd6d0b01711e221fcad83047d4774a7d4dccf3cffb4136ea/)

- **Familie:** MalwareX-gen [Pws]
- **Erkannt von:** 34 von 72 Engines (47.2%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** MalwareX-gen [Pws]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (34/72):**

| Engine | Erkannter Name |
|--------|----------------|
| APEX | `Malicious` |
| AVG | `MalwareX-gen [Pws]` |
| AhnLab-V3 | `Infostealer/Win.Lzveil.R801029` |
| Avast | `MalwareX-gen [Pws]` |
| Bkav | `W32.Malware.3E2485CF` |
| CrowdStrike | `win/malicious_confidence_100% (D)` |
| Cylance | `Unsafe` |
| DeepInstinct | `MALICIOUS` |
| ESET-NOD32 | `Win64/Injector.AOW trojan` |
| Elastic | `malicious (high confidence)` |
| Fortinet | `W64/MALD2.KHQY!tr` |
| Google | `Detected` |
| Gridinsoft | `Trojan.Win64.Agent.sa` |
| Ikarus | `Trojan.Win64.Wacatac` |
| Kaspersky | `UDS:Trojan.Win32.Injuke` |
| Kingsoft | `Win32.Troj.Undef.a` |
| Lionic | `Trojan.Win32.Generic.4!c` |
| Malwarebytes | `Generic.Malware/Suspicious` |
| MaxSecure | `Trojan.W32.251126.WardenStealer.a.swat.YR` |
| McAfeeD | `Trojan:Win/RavenStealer.NE` |
| Microsoft 🛡️ | `Trojan:Win32/Wacatac.B!ml` |
| Paloalto | `generic.ml` |
| Panda | `Trj/PhxBzA.A` |
| Rising | `Trojan.Kryptik@AI.87 (RDML:XBHbxuK55b3OwqDMdF1pVQ)` |
| Sangfor | `Trojan.Win64.Agent.V8wg` |
| SentinelOne | `Static AI - Suspicious PE` |
| Sophos | `Mal/Generic-S` |
| Symantec | `ML.Attribute.HighConfidence` |
| Tencent | `Trojan.Win64.Shellcoderunner.16009525` |
| TrellixENS | `Artemis!E3EE9CD90D02` |
| Varist | `W64/Agent.NRC.gen!Eldorado` |
| Webroot | `Win.Trojan.Gen` |
| alibabacloud | `Trojan:Win/Wacatac.B9nj` |
| huorong | `Trojan/W64.Agent.dl!crit` |

### [5b07b79f5a6f671c393a…](https://bazaar.abuse.ch/sample/5b07b79f5a6f671c393a2d339e62082031b55ba0bc5d2f88780a98f4b4a44634/)

- **Familie:** WannaCry
- **Erkannt von:** 53 von 72 Engines (73.6%)
- **Erkennungsqualität:** ✅ GUT ERKANNT
- **Häufigster Name:** Exploit.CVE-2017-0147
- **VT-Reputation:** -12
- **Microsoft Defender:** ✓ **JA** – `Exploit.CVE-2017-0147`

**Erkennende Engines (53/72):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Exploit.CVE-2017-0147` |
| APEX | `Malicious` |
| AVG | `Sf:WNCryLdr-A [Trj]` |
| AhnLab-V3 | `Trojan/Win32.WannaCryptor.R200894` |
| Antiy-AVL | `Trojan[Exploit]/Win64.CVE-2017-0147` |
| Arcabit | `Exploit.CVE-2017-0147` |
| Avast | `Sf:WNCryLdr-A [Trj]` |
| Avira | `EXP/W32.CVE-2017-01.B` |
| BitDefender 🛡️ | `Exploit.CVE-2017-0147` |
| Bkav | `W32.Malware.6A964AB0` |
| CAT-QuickHeal | `Ransom.WcryG.S28363974` |
| CTX | `dll.exploit-kit.cve-2017-0147` |
| ClamAV | `Win.Ransomware.Wanna-9769986-0` |
| CrowdStrike | `win/malicious_confidence_100% (W)` |
| Cynet | `Malicious (score: 100)` |
| DeepInstinct | `MALICIOUS` |
| DrWeb | `Trojan.Encoder.11432` |
| ESET-NOD32 | `Win64/Exploit.CVE-2017-0147.A trojan` |
| Emsisoft | `Exploit.CVE-2017-0147 (B)` |
| F-Secure | `Exploit.EXP/W32.CVE-2017-01.B` |
| Fortinet | `W64/Wanna.AK!tr` |
| GData | `Exploit.CVE-2017-0147` |
| Gridinsoft | `Trojan.Win64.Downloader.oa!s1` |
| Ikarus | `Exploit.CVE-2017-0147` |
| Jiangmin | `Trojan.Wanna.e` |
| K7AntiVirus | `Trojan ( 0058feba1 )` |
| K7GW | `Trojan ( 0058feba1 )` |
| Kaspersky | `Trojan-Ransom.Win32.Wanna.ak` |
| Kingsoft | `Win32.Trojan-Ransom.Wanna.ak` |
| Lionic | `Trojan.Win32.Wanna.ts4v` |
| Malwarebytes | `CVE20170147.Trojan.Exploit.DDS` |
| MaxSecure | `WannaCry.W32.040225.Ransomware.YR` |
| MicroWorld-eScan | `Exploit.CVE-2017-0147` |
| Microsoft 🛡️ | `Ransom:Win32/WannaCrypt!pz` |
| NANO-Antivirus | `Trojan.Win32.Wanna.epclsl` |
| Paloalto | `generic.ml` |
| Panda | `Trj/PhxBzA.A` |
| Rising | `Exploit.EternalBlue!1.AAED (CLASSIC)` |
| Sangfor | `Ransom.Win32.Save.WannaCry` |
| SentinelOne | `Static AI - Suspicious PE` |
| Skyhigh | `BehavesLike.Win64.Trojan.vc` |
| Sophos | `Mal/Wanna-A` |
| Symantec | `Ransom.Wannacry` |
| Tencent | `Trojan.Win64.Wanna.a` |
| TrellixENS | `Ransom-WannaCry!CC84C46E57CE` |
| VBA32 | `TrojanRansom.Win64.Wanna` |
| VIPRE | `Exploit.CVE-2017-0147` |
| Varist | `W64/S-3d3fcce2!Eldorado` |
| VirIT | `Trojan.Win32.Genus.LWU` |
| Yandex | `Trojan.GenAsa!DtE/ovQwFGg` |
| ZoneAlarm | `Mal/Wanna-A` |
| alibabacloud | `RansomWare:Win/Wannacryptor.6d8dbf74` |
| huorong | `Exploit/EquationDrug.a` |

### [08572a3e76f3e3f3ebae…](https://bazaar.abuse.ch/sample/08572a3e76f3e3f3ebae6b401b47c31a3baf12b4dfc3348bc4e43e529ab77d1e/)

- **Familie:** Prometei
- **Erkannt von:** 38 von 72 Engines (52.8%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Trojan.Linux.Prometei.118
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Trojan.Linux.Prometei.118`

**Erkennende Engines (38/72):**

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
| Kingsoft | `Linux.Backdoor.Prometei.a` |
| Lionic | `Trojan.Linux.Prometei.m!c` |
| McAfeeD | `Trojan:Win/Prometei.P` |
| MicroWorld-eScan | `Trojan.Linux.Prometei.118` |
| Microsoft 🛡️ | `Trojan:Linux/Coinminer.B` |
| Rising | `Backdoor.Prometei/Linux!1.DBE7 (CLASSIC)` |
| Sangfor | `Backdoor.Linux.Prometei.Vvah` |
| SentinelOne | `Static AI - Malicious ELF` |
| Skyhigh | `Prometei!0A09BE8C480F` |
| Sophos | `Mal/Generic-S` |
| Symantec | `Trojan.Promete!ATN` |
| Tencent | `Backdoor.Linux.Prometei.c` |
| TrendMicro | `Backdoor.Linux.PROMETEI.USBLKT26` |
| VIPRE | `Trojan.Linux.Prometei.118` |
| Varist | `E64/PrometeiS.C` |
| alibabacloud | `Backdoor:Linux/Prometei.CZ` |
| huorong | `Trojan/Prometei.c` |

### [c7937a0589cfc76c51ef…](https://bazaar.abuse.ch/sample/c7937a0589cfc76c51ef46b2f4e5b5d7e3da42bf01740baebe5e3d45c8cb0b88/) ⭐ **WOCHEN-SAMPLE**

- **Familie:** ConnectWise
- **Erkannt von:** 29 von 74 Engines (39.2%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Unwanted-Program ( 005c6d501 )
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Trojan:Win32/Suschil!rfn`

**Erkennende Engines (29/74):**

| Engine | Erkannter Name |
|--------|----------------|
| Antiy-AVL | `RiskWare[RemoteAdmin]/MSIL.ConnectWise` |
| Bkav | `W32.Malware.CE6D6E6` |
| Cylance | `Unsafe` |
| DeepInstinct | `MALICIOUS` |
| ESET-NOD32 | `Win32/RemoteAdmin.ConnectWiseControl.E potentially unsafe application` |
| Elastic | `malicious (high confidence)` |
| Fortinet | `W32/PossibleThreat` |
| GData | `Win32.Trojan.Agent.TQDT4J` |
| Google | `Detected` |
| Ikarus | `PUA.MSIL.ConnectWise` |
| K7AntiVirus | `Unwanted-Program ( 005c6d501 )` |
| K7GW | `Unwanted-Program ( 005c6d501 )` |
| Kingsoft | `Win32.HACKTOOL.RemoteAdmin.v` |
| Lionic | `Trojan.Win32.ConnectWise.4!c` |
| Malwarebytes | `RiskWare.ConnectWise.Abused` |
| Microsoft 🛡️ | `Trojan:Win32/Suschil!rfn` |
| NANO-Antivirus | `Trojan.Win32.Drop.llafhv` |
| Paloalto | `generic.ml` |
| Panda | `Trj/PhxBzA.A` |
| Rising | `Trojan.Generic!8.C3 (CLOUD)` |
| SentinelOne | `Static AI - Suspicious PE` |
| Symantec | `ML.Attribute.HighConfidence` |
| Tencent | `Trojan.Win32.Agent.16004532` |
| TrendMicro-HouseCall | `TROJ_GEN.R002H06K926` |
| VBA32 | `BScope.Riskware.ConnectWise` |
| Varist | `W32/ConnectWise.B.gen!Eldorado` |
| VirIT | `Trojan.Win32.GenusC.IHR` |
| Zillya | `Tool.Convagent.Win32.869` |
| huorong | `HackTool/ConnectWiseControl.i` |


## Top Tags

- **elf** (69×)
- **Mirai** (51×)
- **Torii** (43×)
- **exe** (15×)
- **Prometei** (14×)
- **cowrie** (8×)
- **honeypot** (8×)
- **SilverFox** (6×)
- **ValleyRAT** (6×)
- **sh** (5×)
- **dionaea** (3×)
- **WannaCry** (3×)
- **Gafgyt** (2×)
- **RustyStealer** (2×)
- **signed** (2×)

## Änderungen – 24h-Vergleich

- ↑ **Mirai** +40 (11→51)
- ↓ **unbekannt** -11 (32→21)
- ↑ **Prometei** +4 (10→14)
- ↑ **WannaCry** +2 (1→3)
- neu: **RustyStealer** (2)
- neu: **Gh0stRAT** (1)
- neu: **ValleyRAT** (1)
- ↓ **SilentNet** -3 (4→1)
- neu: **MalwareX-gen [Pws]** (1)
- weg: **SalatStealer** (war 6)
- weg: **QuasarRAT** (war 5)
- weg: **AsyncRAT** (war 2)
- weg: **njrat** (war 2)
- weg: **CoinMiner** (war 4)
- weg: **RemusStealer** (war 2)
- weg: **Snowlight** (war 5)
- weg: **CatStorm** (war 4)
- weg: **RevStealer** (war 2)

## Änderungen – 7d-Vergleich

- ↑ **Mirai** +34 (17→51)
- ↓ **unbekannt** -16 (37→21)
- ↑ **Prometei** +7 (7→14)
- ↑ **WannaCry** +2 (1→3)
- neu: **RustyStealer** (2)
- neu: **VShell** (2)
- neu: **Gh0stRAT** (1)
- neu: **MalwareX-gen [Pws]** (1)
- weg: **EasyShell** (war 5)
- weg: **Snowlight** (war 4)
- weg: **CatStorm** (war 3)
- weg: **FunStealer** (war 3)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 9.759 MB |
| σ Dateigröße | 28.730 MB |
| Ø Risiko-Score | 69.7/100 |
| Ø Klassifikations-Konfidenz | 75.5% |
| Samples mit VT | 5/101 |
| Samples mit MITRE | 52/101 |
| Eindeutige Familien | 14 |
| Eindeutige Tags | 47 |
| Unbekannte Familien | 5 (5.0%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 18:37 | [14843838b9c9…](https://bazaar.abuse.ch/sample/14843838b9c9214643a9fd511a310d96aec1be5dda2b5b21890b549a54aa5e22/) | `elf` | unbekannt | 43.3 | – | – | 🇩🇪DE |
| 18:36 | [8fc51709cc69…](https://bazaar.abuse.ch/sample/8fc51709cc69b6aa592d3fc43b86a812f7a25741604f4acab2c5d6fdcf52efbc/) | `elf` | unbekannt | 43.3 | – | – | 🇩🇪DE |
| 18:36 | [9deed4298cff…](https://bazaar.abuse.ch/sample/9deed4298cff6ca9f561ee3f8f9890944cc607d5be4493f9d354288beff2347f/) | `elf` | unbekannt | 43.3 | – | – | 🇩🇪DE |
| 18:36 | [69a93d2fdd47…](https://bazaar.abuse.ch/sample/69a93d2fdd473fb2b1fda37c3ea50a5de8629af6f422b415ff700766a8dcf38b/) | `elf` | Mirai | 84.5 | – | – | 🇩🇪DE |
| 18:35 | [18072077141f…](https://bazaar.abuse.ch/sample/18072077141f05e760fc4e432de4b484eb8adab9c935be7fc8808ba6243cc934/) | `exe` | unbekannt | 39.1 | – | – | 🇺🇸US |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 29.11.2026 18:39 UTC*