# MalwareBazaar – 23.12.2026 02:00 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `9052573ef6bc5a1d9b49…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **64** |
| Höchster Score | **89.2/100** – 7a0eefc803432034… |
| Häufigste Familie | **Mirai** (60x) |
| Häufigster Typ | **elf** (72x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 5 Samples |
| MITRE gemappt | 62 Samples |
| Ø Dateigröße | 1.30 MB (σ=3.07) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 72 | 71.3%  ██████████████ |
| `macho` | 9 | 8.9%  █ |
| `exe` | 8 | 7.9%  █ |
| `sh` | 5 | 5.0%   |
| `apk` | 3 | 3.0%   |
| `hta` | 1 | 1.0%   |
| `js` | 1 | 1.0%   |
| `msi` | 1 | 1.0%   |
| `dll` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | Mirai | 60 | 59.4% |
| 2 | unbekannt | 30 | 29.7% |
| 3 | Prometei | 5 | 5.0% |
| 4 | RemcosRAT | 1 | 1.0% |
| 5 | Gafgyt | 1 | 1.0% |
| 6 | QuasarRAT | 1 | 1.0% |
| 7 | ConnectWise | 1 | 1.0% |
| 8 | Hajime | 1 | 1.0% |
| 9 | Tofsee | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Botnet/IoT | 61 | 60.4% | 95% |
| Linux-Malware | 10 | 9.9% | 45% |
| Loader | 9 | 8.9% | 75% |
| Windows-Malware | 8 | 7.9% | 35% |
| Andere / Unbekannt | 5 | 5.0% | 20% |
| RAT | 3 | 3.0% | 88% |
| Android-Malware | 2 | 2.0% | 45% |
| Trojaner | 2 | 2.0% | 65% |
| Skript/Dropper | 1 | 1.0% | 35% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 64 | 63.4% |
| 🟠 HOCH | 11 | 10.9% |
| 🟡 MITTEL | 21 | 20.8% |
| 🟢 NIEDRIG | 5 | 5.0% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [7a0eefc8034320…](https://bazaar.abuse.ch/sample/7a0eefc803432034981da031fd3c8f85346aebd80882174fbe2b7c1df461061f/) | RemcosRAT | RAT | **89.2** | 🔴 KRITISCH | – | – | ? |
| [4c1fd22003d99f…](https://bazaar.abuse.ch/sample/4c1fd22003d99f1c6daa9ae3cdb32a5b0a2a8251f2ab962627c64d21156f5fd8/) | QuasarRAT | RAT | **89.2** | 🔴 KRITISCH | – | – | ? |
| [4e67732a5be182…](https://bazaar.abuse.ch/sample/4e67732a5be182abd58981a61ff1ea9bb85417cdc16348458beb1b0007d119b0/) | Mirai | Botnet/IoT | **84.5** | 🔴 KRITISCH | – | – | ? |
| [49ff51cdf705d4…](https://bazaar.abuse.ch/sample/49ff51cdf705d471a048309ce46ad27700ad13c813ef7f59f22f4cc443754583/) | Mirai | Botnet/IoT | **84.5** | 🔴 KRITISCH | – | – | ? |
| [83ab8422f72678…](https://bazaar.abuse.ch/sample/83ab8422f726785f912e943dafb8e9718ef83a498aef23972e00c4046b672c57/) | Mirai | Botnet/IoT | **84.5** | 🔴 KRITISCH | – | – | ? |
| [974478e2757953…](https://bazaar.abuse.ch/sample/974478e275795302c77c16ba13b8022706a85c45a40e03408f2d477d09c20cdd/) | Mirai | Botnet/IoT | **84.5** | 🔴 KRITISCH | 16.2% | 🟡 SCHWACH ERKANNT | ✗ |
| [4a6bd0c19caec3…](https://bazaar.abuse.ch/sample/4a6bd0c19caec3581cd7ff82b2cc561f31fd61f5bb961d6cde26c56b1e3d0f25/) | Mirai | Botnet/IoT | **84.5** | 🔴 KRITISCH | – | – | ? |
| [6292272cf9e3c5…](https://bazaar.abuse.ch/sample/6292272cf9e3c5ec385f6889bf2a1f882063c5d241836642f906963a31de2c20/) | Mirai | Botnet/IoT | **84.5** | 🔴 KRITISCH | – | – | ? |
| [0b9ee091dd43fd…](https://bazaar.abuse.ch/sample/0b9ee091dd43fd356c188bf49bcc0f3596e52157b0df57cdfa540b63302c95b7/) | Mirai | Botnet/IoT | **84.5** | 🔴 KRITISCH | – | – | ? |
| [df58a2f23dd31d…](https://bazaar.abuse.ch/sample/df58a2f23dd31d28f11ad3650cd0a9fb33d0ab92f6c1928a8bb4ea278244e8ee/) | Mirai | Botnet/IoT | **84.5** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.0% Erkennungsrate (6831/8431 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.0% | 6831/8431 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.5% | 6533/8431 |
| 6 | Ad-Aware | 75.0% | 3/4 |
| 7 | Kaspersky | 74.9% | 6313/8430 |
| 8 | Google | 71.3% | 6007/8427 |
| 9 | Rising | 68.7% | 5788/8431 |
| 10 | Varist | 66.1% | 5566/8426 |
| 11 | Tencent | 65.0% | 5337/8205 |
| 12 | Avast | 64.7% | 5449/8427 |
| 13 | AVG | 64.7% | 5449/8426 |
| 14 | Tamiza | 62.3% | 86/138 |
| 15 | huorong | 61.1% | 5147/8422 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 77 | 76.2% |
| 🪟 Windows | 11 | 10.9% |
| 🍎 macOS | 9 | 8.9% |
| 🤖 Android | 3 | 3.0% |
| ❓ Unbekannt | 1 | 1.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 87 | 86.1% |
| MaaS-Loader | 9 | 8.9% |
| APK-Sideloading | 3 | 3.0% |
| Drive-By / Exploit-Kit | 1 | 1.0% |
| Trojanisierte Software | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 73 | 72.3% |
| 2 | 🇺🇸 US | 20 | 19.8% |
| 3 | 🇫🇷 FR | 5 | 5.0% |
| 4 | 🇳🇱 NL | 1 | 1.0% |
| 5 | 🇨🇭 CH | 1 | 1.0% |
| 6 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 62 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 60 |
| Lateral Movement | 60 |
| Command and Control | 2 |
| Collection | 1 |
| Exfiltration | 1 |

<details><summary>7a0eefc803432034981d… – RemcosRAT | 🔴 KRITISCH 89.2/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>4c1fd22003d99f1c6daa… – QuasarRAT | 🔴 KRITISCH 89.2/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1219](https://attack.mitre.org/techniques/T1219/) | Remote Access Software |
| Exfiltration | [T1041](https://attack.mitre.org/techniques/T1041/) | Exfiltration Over C2 Channel |

</details>
<details><summary>4e67732a5be182abd589… – Mirai | 🔴 KRITISCH 84.5/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>49ff51cdf705d471a048… – Mirai | 🔴 KRITISCH 84.5/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>83ab8422f726785f912e… – Mirai | 🔴 KRITISCH 84.5/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [974478e275795302c77c…](https://bazaar.abuse.ch/sample/974478e275795302c77c16ba13b8022706a85c45a40e03408f2d477d09c20cdd/)

- **Familie:** Mirai
- **Erkannt von:** 12 von 74 Engines (16.2%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:Mirai-AJJ [PUP]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (12/74):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:Mirai-AJJ [PUP]` |
| Antiy-AVL | `Trojan/Linux.Mirai` |
| Avast | `ELF:Mirai-AJJ [PUP]` |
| Avira | `PUA/LINUX.Mirai.AJJ` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.Mirai.10201` |
| F-Secure | `PotentialRisk.PUA/LINUX.Mirai.AJJ` |
| Google | `Detected` |
| Ikarus | `Trojan.Linux.MiraiTR` |
| McAfeeD | `Trojan:Linux/Mirai.ERC` |
| Microsoft 🛡️ | `Trojan:Linux/Mirai.Y!MTB` |
| Tamiza | `Backdoor:Linux/Gafgyt.B` |

### [e0eae79bdb4ff4927598…](https://bazaar.abuse.ch/sample/e0eae79bdb4ff4927598aca8412331fd220babb05cc8d96f2192ed391d3b93a1/)

- **Familie:** Mirai
- **Erkannt von:** 24 von 74 Engines (32.4%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:Gafgyt-KR [Trj]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (24/74):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:Gafgyt-KR [Trj]` |
| Antiy-AVL | `Trojan[Backdoor]/Linux.Mirai` |
| Avast | `ELF:Gafgyt-KR [Trj]` |
| Avast-Mobile | `ELF:Gafgyt-KS [Trj]` |
| Avira | `EXP/ELF.Gafgyt.I` |
| ClamAV | `Unix.Trojan.Mirai-7640640-0` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.Mirai.10808` |
| ESET-NOD32 | `Linux/Mirai.ETS trojan` |
| Elastic | `Linux.Trojan.Gafgyt` |
| F-Secure | `Exploit.EXP/ELF.Gafgyt.I` |
| Fortinet | `ELF/Mirai.ETS!tr` |
| Ikarus | `Backdoor.Linux.Mirai` |
| Kaspersky | `HEUR:Backdoor.Linux.Mirai.ln` |
| MaxSecure | `linux.gafgyt.181120.a.YR` |
| Microsoft 🛡️ | `Backdoor:Linux/Mirai.BH!MTB` |
| Rising | `Backdoor.Mirai/Linux!1.14387 (CLASSIC)` |
| Sangfor | `Suspicious.Linux.Save.a` |
| SentinelOne | `Static AI - Malicious ELF` |
| Tamiza | `ML:Linux/Generic.T5` |
| Tencent | `Backdoor.Linux.Mirai.uwdra` |
| Varist | `E64/Mirai.A.gen!Camelot` |
| alibabacloud | `DDOS:Linux/Mirai` |
| huorong | `Trojan/Linux.Mirai.al!crit` |

### [eaf026bea3aa44efc43c…](https://bazaar.abuse.ch/sample/eaf026bea3aa44efc43cbe32b6fcc28352cb65fd06768e96736d218024869e46/)

- **Familie:** Mirai
- **Erkannt von:** 28 von 74 Engines (37.8%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:Gafgyt-KS [Trj]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (28/74):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:Gafgyt-KS [Trj]` |
| AhnLab-V3 | `Linux/Mirai13.Exp` |
| Antiy-AVL | `Trojan[Backdoor]/Linux.Mirai` |
| Avast | `ELF:Gafgyt-KS [Trj]` |
| Avast-Mobile | `ELF:Gafgyt-KS [Trj]` |
| Avira | `TR/LINUX.Gafgyt.KS` |
| ClamAV | `Unix.Trojan.Mirai-10060414-0` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.Mirai.10808` |
| ESET-NOD32 | `Linux/Mirai.ETS trojan` |
| Elastic | `Linux.Generic.Threat` |
| F-Secure | `Trojan.TR/LINUX.Gafgyt.KS` |
| Fortinet | `ELF/Mirai.ETS!tr` |
| Google | `Detected` |
| Ikarus | `Linux.Bot` |
| Kaspersky | `HEUR:Backdoor.Linux.Mirai.ln` |
| MaxSecure | `linux.gafgyt.181120.a.YR` |
| McAfeeD | `Trojan:Linux/Mirai.ERC` |
| Microsoft 🛡️ | `Backdoor:Linux/Mirai.AW!xp` |
| Rising | `Backdoor.Mirai/Linux!1.11724 (CLASSIC)` |
| Sangfor | `Suspicious.Linux.Save.a` |
| SentinelOne | `Static AI - Malicious ELF` |
| Tamiza | `Backdoor:Linux/VPNFilter.B` |
| Tencent | `Trojan.Linux.Mirai.zf` |
| TrendMicro | `Backdoor.Linux.BASHLITE.SMJC11` |
| TrendMicro-HouseCall | `Backdoor.Linux.BASHLITE.SMJC11` |
| Varist | `E32/Mirai.G.gen!Camelot` |
| huorong | `Trojan/Linux.Mirai.al!crit` |

### [5fbe4645d153c61d2ac8…](https://bazaar.abuse.ch/sample/5fbe4645d153c61d2ac89fa8f4bfd276bf086c11ca1f4cdf587ad8dce88e9250/)

- **Familie:** Hajime
- **Erkannt von:** 35 von 74 Engines (47.3%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Trojan.Linux.Agent.HGD
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Trojan.Linux.Agent.HGD`

**Erkennende Engines (35/74):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Trojan.Linux.Agent.HGD` |
| AVG | `ELF:Hajime-G [Trj]` |
| AhnLab-V3 | `Downloader/Linux.Hajime.960` |
| Antiy-AVL | `Trojan[Downloader]/Linux.Hajime.a` |
| Arcabit | `Trojan.Linux.Agent.HGD` |
| Avast | `ELF:Hajime-G [Trj]` |
| Avast-Mobile | `ELF:Hajime-G [Trj]` |
| Avira | `TR/LINUX.Hajime.G` |
| BitDefender 🛡️ | `Trojan.Linux.Agent.HGD` |
| CTX | `elf.trojan.generic` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.Mirai.6536` |
| ESET-NOD32 | `Linux/TrojanDownloader.Hajime.A trojan` |
| Emsisoft | `Trojan.Linux.Agent.HGD (B)` |
| F-Secure | `Trojan.TR/LINUX.Hajime.G` |
| Fortinet | `ELF/Hajime.A!tr` |
| GData | `Linux.Trojan-Downloader.Hajime.A` |
| Google | `Detected` |
| Ikarus | `Trojan-Downloader.Linux.Hajime` |
| K7GW | `Trojan ( 0040ff891 )` |
| Kaspersky | `Trojan-Downloader.Linux.NyaDrop.b` |
| MaxSecure | `Downloader.WIN32.290121.Linux.NyaDrop.b.YR` |
| MicroWorld-eScan | `Trojan.Linux.Agent.HGD` |
| Microsoft 🛡️ | `TrojanDownloader:Linux/Hajime.A!xp` |
| NANO-Antivirus | `Trojan.ElfArm32.Downloader.fhlevg` |
| Rising | `Downloader.Hajime/Linux!1.C2D4 (CLASSIC)` |
| Sangfor | `Suspicious.Linux.Save.a` |
| Skyhigh | `Linux/Hajime.a` |
| Tencent | `Trojan.Linux.NyaDrop.bd` |
| TrellixENS | `Linux/Hajime.a` |
| TrendMicro | `Possible_HAJIME.SMLB1` |
| TrendMicro-HouseCall | `Possible_HAJIME.SMLB1` |
| VIPRE | `Trojan.Linux.Agent.HGD` |
| Varist | `E32/Hajime.A.gen!Camelot` |
| huorong | `TrojanDownloader/Linux.Hajime.a` |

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

- **elf** (72×)
- **Mirai** (59×)
- **Torii** (55×)
- **Gafgyt** (12×)
- **honeypot** (9×)
- **ClickFix** (9×)
- **Foxveil** (9×)
- **loader** (9×)
- **Mach-O** (9×)
- **macho** (9×)
- **macOS** (9×)
- **exe** (8×)
- **cowrie** (5×)
- **Prometei** (5×)
- **sh** (5×)

## Änderungen – 24h-Vergleich

- ↑ **Mirai** +44 (16→60)
- ↓ **unbekannt** -27 (57→30)
- ↓ **Prometei** -3 (8→5)
- neu: **RemcosRAT** (1)
- neu: **Gafgyt** (1)
- neu: **QuasarRAT** (1)
- neu: **ConnectWise** (1)
- ↓ **Hajime** -1 (2→1)
- weg: **FunStealer** (war 10)

## Änderungen – 7d-Vergleich

- ↑ **Mirai** +37 (23→60)
- ↓ **unbekannt** -20 (50→30)
- neu: **RemcosRAT** (1)
- neu: **Gafgyt** (1)
- neu: **QuasarRAT** (1)
- weg: **VisionBot** (war 8)
- weg: **FunStealer** (war 3)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 1.297 MB |
| σ Dateigröße | 3.071 MB |
| Ø Risiko-Score | 71.4/100 |
| Ø Klassifikations-Konfidenz | 77.4% |
| Samples mit VT | 5/101 |
| Samples mit MITRE | 62/101 |
| Eindeutige Familien | 9 |
| Eindeutige Tags | 36 |
| Unbekannte Familien | 5 (5.0%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 01:58 | [eceb8c09ce4a…](https://bazaar.abuse.ch/sample/eceb8c09ce4a48f4a7e59fc86c62dbbae7f457ae6cd0cfdc99fe10c69a648689/) | `elf` | unbekannt | 43.3 | – | – | 🇩🇪DE |
| 01:57 | [4e67732a5be1…](https://bazaar.abuse.ch/sample/4e67732a5be182abd58981a61ff1ea9bb85417cdc16348458beb1b0007d119b0/) | `elf` | Mirai | 84.5 | – | – | 🇩🇪DE |
| 01:56 | [49ff51cdf705…](https://bazaar.abuse.ch/sample/49ff51cdf705d471a048309ce46ad27700ad13c813ef7f59f22f4cc443754583/) | `elf` | Mirai | 84.5 | – | – | 🇩🇪DE |
| 01:56 | [83ab8422f726…](https://bazaar.abuse.ch/sample/83ab8422f726785f912e943dafb8e9718ef83a498aef23972e00c4046b672c57/) | `elf` | Mirai | 84.5 | – | – | 🇩🇪DE |
| 01:54 | [587658c8e30b…](https://bazaar.abuse.ch/sample/587658c8e30b55816ed259001446b807b472034ae2a67c1c40011c3cc0d3345e/) | `elf` | unbekannt | 43.3 | – | – | 🇺🇸US |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 23.12.2026 02:00 UTC*