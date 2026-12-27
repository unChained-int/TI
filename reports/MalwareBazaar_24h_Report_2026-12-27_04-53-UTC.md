# MalwareBazaar – 27.12.2026 04:53 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `93ef52eef6e78c673491…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **22** |
| Höchster Score | **89.6/100** – e036bd674f7d5864… |
| Häufigste Familie | **unbekannt** (54x) |
| Häufigster Typ | **elf** (54x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 5 Samples |
| MITRE gemappt | 15 Samples |
| Ø Dateigröße | 2.48 MB (σ=5.24) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 54 | 53.5%  ██████████ |
| `exe` | 20 | 19.8%  ███ |
| `sh` | 10 | 9.9%  █ |
| `zip` | 7 | 6.9%  █ |
| `apk` | 6 | 5.9%  █ |
| `dll` | 2 | 2.0%   |
| `bat` | 1 | 1.0%   |
| `macho` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 54 | 53.5% |
| 2 | Snowlight | 20 | 19.8% |
| 3 | Mirai | 11 | 10.9% |
| 4 | Prometei | 5 | 5.0% |
| 5 | Meterpreter | 3 | 3.0% |
| 6 | njrat | 2 | 2.0% |
| 7 | VShell | 1 | 1.0% |
| 8 | Amadey | 1 | 1.0% |
| 9 | CoinMiner | 1 | 1.0% |
| 10 | SalatStealer | 1 | 1.0% |
| 11 | SNOWLIGHT | 1 | 1.0% |
| 12 | NanoCore | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Linux-Malware | 40 | 39.6% | 45% |
| Andere / Unbekannt | 14 | 13.9% | 20% |
| Windows-Malware | 13 | 12.9% | 35% |
| Botnet/IoT | 11 | 10.9% | 95% |
| RAT | 7 | 6.9% | 84% |
| Android-Malware | 6 | 5.9% | 45% |
| Infostealer | 4 | 4.0% | 75% |
| Loader | 3 | 3.0% | 75% |
| Cryptominer | 2 | 2.0% | 75% |
| Trojaner | 1 | 1.0% | 65% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 22 | 21.8% |
| 🟠 HOCH | 6 | 5.9% |
| 🟡 MITTEL | 59 | 58.4% |
| 🟢 NIEDRIG | 14 | 13.9% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [e036bd674f7d58…](https://bazaar.abuse.ch/sample/e036bd674f7d58645fc68097bad2bebb1f7ec91630003e0a0ce301e3684844ef/) | njrat | RAT | **89.6** | 🔴 KRITISCH | – | – | ? |
| [efeb41b46145c0…](https://bazaar.abuse.ch/sample/efeb41b46145c0a1f83b0572cd5aa1f648cfb2be6582a74d8cf8d0572ab705af/) | NanoCore | RAT | **88.0** | 🔴 KRITISCH | – | – | ? |
| [35022d00dec6c8…](https://bazaar.abuse.ch/sample/35022d00dec6c8902139c37bb990142dbd807effa6cc55e83fcdc2c462159a4e/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [f70ed10756c424…](https://bazaar.abuse.ch/sample/f70ed10756c4240359868c65b25a6cdf598c7fb6e3197a431fb6cbcacd562124/) | Mirai | Botnet/IoT | **84.1** | 🔴 KRITISCH | – | – | ? |
| [82a0e31b07c1c2…](https://bazaar.abuse.ch/sample/82a0e31b07c1c29ff41b7eeaa8501aef1e977190969e26fcf335653b6d3847cc/) | Mirai | Botnet/IoT | **84.0** | 🔴 KRITISCH | – | – | ? |
| [0a7517602185d3…](https://bazaar.abuse.ch/sample/0a7517602185d3980d64dee62558d19a5a8294e3a85f863a45d7372e7963756f/) | Mirai | Botnet/IoT | **84.0** | 🔴 KRITISCH | – | – | ? |
| [e780bef80fd31e…](https://bazaar.abuse.ch/sample/e780bef80fd31e8353b97d20b74410743e1fcdb88c6ee5e4d933f18d7161413c/) | Mirai | Botnet/IoT | **84.0** | 🔴 KRITISCH | – | – | ? |
| [e12c0a4ce676e2…](https://bazaar.abuse.ch/sample/e12c0a4ce676e2d81b507080e35f30b171a4d2f2c34d597d3d6c6ff1809d47c1/) | Mirai | Botnet/IoT | **83.6** | 🔴 KRITISCH | – | – | ? |
| [47802d665b08e1…](https://bazaar.abuse.ch/sample/47802d665b08e1b6ece6f0ec821818df8a77aa061bf8a2715e70315b87f99313/) | Mirai | Botnet/IoT | **83.6** | 🔴 KRITISCH | – | – | ? |
| [376378a4379efa…](https://bazaar.abuse.ch/sample/376378a4379efa02dbbacadb2d46b572b25d566e1c6d0b3ce2addf75eba14052/) | Mirai | Botnet/IoT | **83.6** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.0% Erkennungsrate (6883/8495 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.0% | 6883/8495 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.4% | 6579/8495 |
| 6 | Ad-Aware | 75.0% | 3/4 |
| 7 | Kaspersky | 74.8% | 6354/8494 |
| 8 | Google | 71.3% | 6054/8491 |
| 9 | Rising | 68.6% | 5830/8495 |
| 10 | Tamiza | 67.0% | 134/200 |
| 11 | Varist | 66.0% | 5604/8490 |
| 12 | Tencent | 65.0% | 5377/8269 |
| 13 | Avast | 64.7% | 5494/8491 |
| 14 | AVG | 64.7% | 5494/8490 |
| 15 | huorong | 61.2% | 5191/8486 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 68 | 67.3% |
| 🪟 Windows | 22 | 21.8% |
| 🤖 Android | 6 | 5.9% |
| 📦 Archiv | 4 | 4.0% |
| 🍎 macOS | 1 | 1.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 93 | 92.1% |
| APK-Sideloading | 6 | 5.9% |
| MaaS-Loader | 2 | 2.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇺🇸 US | 57 | 56.4% |
| 2 | 🇩🇪 DE | 20 | 19.8% |
| 3 | 🇳🇱 NL | 7 | 6.9% |
| 4 | 🌐 MY | 6 | 5.9% |
| 5 | 🇫🇷 FR | 6 | 5.9% |
| 6 | 🇨🇭 CH | 3 | 3.0% |
| 7 | 🇯🇵 JP | 1 | 1.0% |
| 8 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 15 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 11 |
| Lateral Movement | 11 |
| Command and Control | 2 |
| Collection | 2 |
| Execution | 1 |
| Persistence | 1 |
| Impact | 1 |

<details><summary>e036bd674f7d58645fc6… – njrat | 🔴 KRITISCH 89.6/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>35022d00dec6c8902139… – Mirai | 🔴 KRITISCH 84.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>f70ed10756c424035986… – Mirai | 🔴 KRITISCH 84.1/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>82a0e31b07c1c29ff41b… – Mirai | 🔴 KRITISCH 84.0/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [e0d08b2232e062c4f3bf…](https://bazaar.abuse.ch/sample/e0d08b2232e062c4f3bfaf4be1579acc2a7d9ced2a760dd4b7bec4379a949cec/)

- **Familie:** Meterpreter
- **Erkannt von:** 46 von 74 Engines (62.2%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Gen:Variant.Application.Tedy.2261
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Gen:Variant.Application.Tedy.2261`

**Erkennende Engines (46/74):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Gen:Variant.Application.Tedy.2261` |
| APEX | `Malicious` |
| AVG | `Win64:MalwareX-gen [Trj]` |
| AhnLab-V3 | `Trojan/Win.Generic.R794120` |
| Arcabit | `Trojan.Application.Tedy.D8D5` |
| Avast | `Win64:MalwareX-gen [Trj]` |
| Avira | `TR/W64.MalwareX` |
| BitDefender 🛡️ | `Gen:Variant.Application.Tedy.2261` |
| Bkav | `W32.Malware.6552DE20` |
| CTX | `exe.unknown.tedy` |
| CrowdStrike | `win/malicious_confidence_100% (D)` |
| Cylance | `Unsafe` |
| Cynet | `Malicious (score: 100)` |
| DeepInstinct | `MALICIOUS` |
| DrWeb | `BackDoor.Meterpreter.1492` |
| ESET-NOD32 | `Win64/Rozena.M trojan` |
| Elastic | `Windows.Trojan.Metasploit` |
| Emsisoft | `Gen:Variant.Application.Tedy.2261 (B)` |
| F-Secure | `Trojan.TR/W64.MalwareX` |
| Fortinet | `W64/Rozena.BY!tr` |
| GData | `Gen:Variant.Application.Tedy.2261` |
| Google | `Detected` |
| Ikarus | `Trojan-Spy.Win64.Agent` |
| K7AntiVirus | `Trojan ( 006e37661 )` |
| K7GW | `Trojan ( 006e37661 )` |
| Kaspersky | `HEUR:Trojan.Win32.Generic` |
| Kingsoft | `malware.kb.a.998` |
| Malwarebytes | `Trojan.MetaSploit` |
| MaxSecure | `Backdoor.W64.300326.Meterpreter.YR` |
| McAfeeD | `ti!E0D08B2232E0` |
| MicroWorld-eScan | `Gen:Variant.Application.Tedy.2261` |
| Microsoft 🛡️ | `Trojan:Win32/Mikey.SE!MTB` |
| SUPERAntiSpyware | `Trojan.Agent/Gen-Metasploit` |
| SentinelOne | `Static AI - Malicious PE` |
| Skyhigh | `BehavesLike.Win64.Infected.zz` |
| Sophos | `ATK/Meter-AK` |
| Symantec | `ML.Attribute.HighConfidence` |
| Tamiza | `ML:Win64/Generic.T5` |
| Trapmine | `malicious.high.ml.score` |
| TrellixENS | `Rozena!9DB0F9631B36` |
| VIPRE | `Gen:Variant.Application.Tedy.2261` |
| Varist | `W64/Rozena.IM` |
| VirIT | `Trojan.Win64.Genus.HMN` |
| ZoneAlarm | `ATK/Meter-AK` |
| Zoner | `Probably Heur.ExeHeaderL` |
| huorong | `Trojan/Obfuscated.dq` |

### [4e4977f4d4f1a1ddecf0…](https://bazaar.abuse.ch/sample/4e4977f4d4f1a1ddecf03342a5ad3d7ef266c31d573cb2ca15c2b28ac95882e2/)

- **Familie:** Mirai
- **Erkannt von:** 36 von 74 Engines (48.6%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Trojan.Linux.Mirai.39500712
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Trojan.Linux.Mirai.39500712`

**Erkennende Engines (36/74):**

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
| Microsoft 🛡️ | `Backdoor:Linux/Mirai.AR!MTB` |
| Rising | `Backdoor.Mozi/Linux!1.10195 (CLASSIC)` |
| SentinelOne | `Static AI - Malicious ELF` |
| Skyhigh | `GenericRXNQ-SH!1549642AE9B9` |
| Tamiza | `ML:Linux/Generic.T5` |
| Tencent | `Backdoor.Linux.Mirai.ck` |
| TrellixENS | `GenericRXNQ-SH!1549642AE9B9` |
| VBA32 | `Trojan.Linux.Mirai` |
| VIPRE | `Trojan.Linux.Mirai.39500712` |
| Varist | `E32/Mozi.B` |
| VirIT | `Linux.Mirai.HFL` |
| Zillya | `Trojan.Mirai.Linux.74014` |
| huorong | `Trojan/Linux.Agent.cp` |

### [35050723602d9b44ddec…](https://bazaar.abuse.ch/sample/35050723602d9b44ddeccb4815e7fea48bbe28c378667225ac976cc15b5f8dbc/)

- **Familie:** Snowlight
- **Erkannt von:** 28 von 73 Engines (38.4%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:Downloader-BP [Trj]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (28/73):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:Downloader-BP [Trj]` |
| AhnLab-V3 | `Backdoor/Linux.VShell.XE272` |
| Antiy-AVL | `Trojan/Linux.SAgnt` |
| Avast | `ELF:Downloader-BP [Trj]` |
| Avast-Mobile | `ELF:Downloader-BR [Drp]` |
| Avira | `TR/LINUX.Downloade.BP` |
| ClamAV | `Unix.Downloader.Generic-10032902-0` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.DownLoader.2235` |
| ESET-NOD32 | `Linux/TrojanDownloader.Agent.IT trojan` |
| Elastic | `Linux.Generic.Threat` |
| F-Secure | `Trojan.TR/LINUX.Downloade.BP` |
| Fortinet | `ELF/Agent.IT!tr` |
| Google | `Detected` |
| Ikarus | `Trojan-Downloader.Linux.Agent` |
| Jiangmin | `Trojan.Linux.drq` |
| Kaspersky | `HEUR:Trojan.Linux.Agent.pm` |
| Microsoft 🛡️ | `Trojan:Linux/SAgnt.Q!MTB` |
| Rising | `Backdoor.VShell/Linux!1.1312B (CLASSIC)` |
| SentinelOne | `Static AI - Malicious ELF` |
| Skyhigh | `Downloader-FCQS!F140649EECC9` |
| Sophos | `Linux/Dldr-WW` |
| Tamiza | `Backdoor:Linux/VShell.T1` |
| Tencent | `Trojan.Linux.Downloader.cbh` |
| Varist | `E64/Agent.BD.gen!Eldorado` |
| ZoneAlarm | `Linux/Dldr-WW` |
| alibabacloud | `Backdoor:Linux/Vshell.client.A` |
| huorong | `TrojanDownloader/Linux.Agent.bw` |

### [ad1073960fe864df5e3c…](https://bazaar.abuse.ch/sample/ad1073960fe864df5e3c0bd0b88b87cd5396f2d3ecd71f4aa1974b39bcec2992/)

- **Familie:** Snowlight
- **Erkannt von:** 27 von 72 Engines (37.5%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:Downloader-BP [Trj]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (27/72):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:Downloader-BP [Trj]` |
| AhnLab-V3 | `Backdoor/Linux.VShell.XE272` |
| Antiy-AVL | `Trojan/Linux.SAgnt` |
| Avast | `ELF:Downloader-BP [Trj]` |
| Avast-Mobile | `ELF:Downloader-BR [Drp]` |
| Avira | `TR/LINUX.Downloade.BP` |
| ClamAV | `Unix.Downloader.Generic-10032902-0` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.DownLoader.2235` |
| ESET-NOD32 | `Linux/TrojanDownloader.Agent.IT trojan` |
| Elastic | `Linux.Generic.Threat` |
| F-Secure | `Trojan.TR/LINUX.Downloade.BP` |
| Fortinet | `ELF/Agent.IT!tr` |
| Google | `Detected` |
| Ikarus | `Trojan-Downloader.Linux.Agent` |
| Jiangmin | `Trojan.Linux.drq` |
| Kaspersky | `HEUR:Trojan.Linux.Agent.pm` |
| Microsoft 🛡️ | `Trojan:Linux/SAgnt.Q!MTB` |
| Rising | `Backdoor.VShell/Linux!1.1312B (CLASSIC)` |
| SentinelOne | `Static AI - Malicious ELF` |
| Sophos | `Linux/Dldr-WW` |
| Tamiza | `Backdoor:Linux/VShell.T1` |
| Tencent | `Trojan.Linux.Downloader.cbh` |
| Varist | `E64/Agent.BD.gen!Eldorado` |
| ZoneAlarm | `Linux/Dldr-WW` |
| alibabacloud | `Backdoor:Linux/Vshell.client.A` |
| huorong | `TrojanDownloader/Linux.Agent.bw` |

### [93ef52eef6e78c673491…](https://bazaar.abuse.ch/sample/93ef52eef6e78c673491e3decdf35a93371a8fdbcfe95815980eef4a64e80440/) ⭐ **WOCHEN-SAMPLE**

- **Familie:** njrat
- **Erkannt von:** 60 von 74 Engines (81.1%)
- **Erkennungsqualität:** ✅ GUT ERKANNT
- **Häufigster Name:** Gen:Heur.MSIL.Krypt.!cdmip!.2
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Gen:Heur.MSIL.Krypt.!cdmip!.2`

**Erkennende Engines (60/74):**

| Engine | Erkannter Name |
|--------|----------------|
| APEX | `Malicious` |
| AVG | `Win32:MalwareX-gen [Klg]` |
| AhnLab-V3 | `Malware/Win.Reputation.R816169` |
| Antiy-AVL | `Trojan/MSIL.Bladabindi` |
| Arcabit | `Trojan.MSIL.Krypt.!cdmip!.2` |
| Avast | `Win32:MalwareX-gen [Klg]` |
| Avira | `TR/Dropper.Gen` |
| BitDefender 🛡️ | `Gen:Heur.MSIL.Krypt.!cdmip!.2` |
| Bkav | `W32.Malware.803B3CCC` |
| CAT-QuickHeal | `Trojan.MsilFC.S26036257` |
| CTX | `exe.unknown.msil` |
| ClamAV | `Win.Packed.njRAT-7445143-0` |
| CrowdStrike | `win/malicious_confidence_100% (W)` |
| Cylance | `Unsafe` |
| DeepInstinct | `MALICIOUS` |
| DrWeb | `BackDoor.BladabindiNET.10` |
| ESET-NOD32 | `MSIL/Bladabindi.AZ trojan` |
| Elastic | `malicious (high confidence)` |
| Emsisoft | `Gen:Heur.MSIL.Krypt.!cdmip!.2 (B)` |
| F-Secure | `Trojan.TR/Dropper.Gen` |
| Fortinet | `MSIL/MALD2.F963!tr` |
| GData | `Gen:Heur.MSIL.Krypt.!cdmip!.2` |
| Google | `Detected` |
| Gridinsoft | `Ransom.Win32.Bladabindi.sa` |
| Ikarus | `Gen.MSIL.Krypt` |
| K7AntiVirus | `Trojan ( 700000201 )` |
| K7GW | `Trojan ( 700000201 )` |
| Kaspersky | `HEUR:Trojan-Spy.MSIL.KeyLogger.gen` |
| Kingsoft | `malware.kb.c.1000` |
| Lionic | `Trojan.Win32.Bladabindi.l!c` |
| Malwarebytes | `Trojan.MalPack` |
| MaxSecure | `Trojan.W32.251126.NjRAT.c.swat.YR` |
| McAfeeD | `Trojan:Win/Bladabindi.EBA` |
| MicroWorld-eScan | `Gen:Heur.MSIL.Krypt.!cdmip!.2` |
| Microsoft 🛡️ | `Backdoor:MSIL/Bladabindi!atmn` |
| NANO-Antivirus | `Trojan.Win32.KeyLogger.lhiedu` |
| Paloalto | `generic.ml` |
| Panda | `Trj/GdSda.A` |
| Rising | `Backdoor.njRAT!1.9E49 (CLASSIC)` |
| SUPERAntiSpyware | `Trojan.Agent/Generic` |
| Sangfor | `Trojan.Win32.Save.a` |
| SentinelOne | `Static AI - Malicious PE` |
| Skyhigh | `GenericRXKJ-UU!175EEF13A31C` |
| Sophos | `Troj/MSIL-TMU` |
| Symantec | `Backdoor.Ratenjay!gen3` |
| Tamiza | `Backdoor:MSIL/NjRAT.T1` |
| Tencent | `Trojan.Msil.Bladabindi.16009413` |
| Trapmine | `malicious.moderate.ml.score` |
| TrellixENS | `GenericRXKJ-UU!175EEF13A31C` |
| TrendMicro | `Backdoor.MSIL.BLADABINDI.USBLLD26` |
| TrendMicro-HouseCall | `Trojan.Win32.VSX.PE04CAV` |
| VBA32 | `Trojan.MSIL.Bladabindi.Heur` |
| VIPRE | `Gen:Heur.MSIL.Krypt.!cdmip!.2` |
| Varist | `W32/Bladabindi.HK.gen!Eldorado` |
| VirIT | `Trojan.Win32.MSIL_Heur.A` |
| Webroot | `W32.Malware.gen` |
| Zillya | `Trojan.Bladabindi.Win32.194814` |
| ZoneAlarm | `Troj/MSIL-TMU` |
| alibabacloud | `Trojan:MSIL/Bladabindi.HTZ2XJC` |
| huorong | `Trojan/MSIL.Agent.q` |


## Top Tags

- **elf** (56×)
- **exe** (20×)
- **Snowlight** (20×)
- **honeypot** (14×)
- **Mirai** (7×)
- **cowrie** (7×)
- **ssh** (7×)
- **zip** (7×)
- **Torii** (6×)
- **RAT** (6×)
- **apk** (6×)
- **signed** (6×)
- **Kinsing** (6×)
- **TAJAPPS** (5×)
- **Prometei** (5×)

## Änderungen – 24h-Vergleich

- ↑ **unbekannt** +13 (41→54)
- ↑ **Snowlight** +18 (2→20)
- ↓ **Mirai** -33 (44→11)
- ↑ **Prometei** +3 (2→5)
- neu: **Meterpreter** (3)
- neu: **Amadey** (1)
- neu: **CoinMiner** (1)

## Änderungen – 7d-Vergleich

- ↑ **unbekannt** +10 (44→54)
- ↑ **Snowlight** +19 (1→20)
- ↓ **Mirai** -26 (37→11)
- neu: **Meterpreter** (3)
- ↑ **njrat** +1 (1→2)
- neu: **VShell** (1)
- neu: **Amadey** (1)
- neu: **CoinMiner** (1)
- neu: **SalatStealer** (1)
- weg: **VisionBot** (war 2)
- weg: **FunStealer** (war 3)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 2.481 MB |
| σ Dateigröße | 5.241 MB |
| Ø Risiko-Score | 50.2/100 |
| Ø Klassifikations-Konfidenz | 51.2% |
| Samples mit VT | 5/101 |
| Samples mit MITRE | 15/101 |
| Eindeutige Familien | 12 |
| Eindeutige Tags | 46 |
| Unbekannte Familien | 14 (13.9%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 04:41 | [35022d00dec6…](https://bazaar.abuse.ch/sample/35022d00dec6c8902139c37bb990142dbd807effa6cc55e83fcdc2c462159a4e/) | `elf` | Mirai | 84.4 | – | – | 🇩🇪DE |
| 04:40 | [aff2837f4fd0…](https://bazaar.abuse.ch/sample/aff2837f4fd05c9f0ab5f1e2d2d0e19730004cda61cb1bf084c16d5bdc889b6a/) | `exe` | VShell | 38.9 | – | – | 🇳🇱NL |
| 04:40 | [517144b0ddb3…](https://bazaar.abuse.ch/sample/517144b0ddb308d799d4457e5ee86068ab59643445f947be6636d569a5c7a357/) | `exe` | Amadey | 83.4 | – | – | 🇳🇱NL |
| 04:40 | [e0d08b2232e0…](https://bazaar.abuse.ch/sample/e0d08b2232e062c4f3bfaf4be1579acc2a7d9ced2a760dd4b7bec4379a949cec/) | `exe` | Meterpreter | 69.6 | 62.2% | 🟠 MÄSSIG ERKANNT | 🇳🇱NL |
| 04:40 | [f10bdf25639d…](https://bazaar.abuse.ch/sample/f10bdf25639de7d35b21b3ec60097f9086cf616d5e1582a2798f9ba91a90f485/) | `exe` | Meterpreter | 38.9 | – | – | 🇳🇱NL |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 27.12.2026 04:53 UTC*