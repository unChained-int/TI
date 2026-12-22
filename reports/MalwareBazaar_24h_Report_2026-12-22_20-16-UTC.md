# MalwareBazaar – 22.12.2026 20:16 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `9052573ef6bc5a1d9b49…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **45** |
| Höchster Score | **87.6/100** – d9cb9379692b7411… |
| Häufigste Familie | **unbekannt** (54x) |
| Häufigster Typ | **elf** (34x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 5 Samples |
| MITRE gemappt | 23 Samples |
| Ø Dateigröße | 6.46 MB (σ=24.16) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 34 | 33.7%  ██████ |
| `exe` | 30 | 29.7%  █████ |
| `sh` | 17 | 16.8%  ███ |
| `hta` | 4 | 4.0%   |
| `apk` | 4 | 4.0%   |
| `macho` | 4 | 4.0%   |
| `vbs` | 2 | 2.0%   |
| `jar` | 2 | 2.0%   |
| `au3` | 1 | 1.0%   |
| `ps1` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 54 | 53.5% |
| 2 | Mirai | 19 | 18.8% |
| 3 | Prometei | 11 | 10.9% |
| 4 | RustyStealer | 2 | 2.0% |
| 5 | Hajime | 2 | 2.0% |
| 6 | CoinMiner | 2 | 2.0% |
| 7 | ClaritasRAT | 1 | 1.0% |
| 8 | TeaHackRAT | 1 | 1.0% |
| 9 | AnonStealer | 1 | 1.0% |
| 10 | NRTHRAT | 1 | 1.0% |
| 11 | AsyncRAT | 1 | 1.0% |
| 12 | OduStealer | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Andere / Unbekannt | 22 | 21.8% | 20% |
| Botnet/IoT | 19 | 18.8% | 95% |
| RAT | 16 | 15.8% | 78% |
| Linux-Malware | 14 | 13.9% | 45% |
| Infostealer | 8 | 7.9% | 75% |
| Skript/Dropper | 7 | 6.9% | 35% |
| Windows-Malware | 4 | 4.0% | 35% |
| Trojaner | 3 | 3.0% | 65% |
| Loader | 3 | 3.0% | 75% |
| Android-Malware | 2 | 2.0% | 45% |
| Spyware | 1 | 1.0% | 75% |
| Cryptominer | 1 | 1.0% | 75% |
| Backdoor | 1 | 1.0% | 75% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 45 | 44.6% |
| 🟠 HOCH | 7 | 6.9% |
| 🟡 MITTEL | 27 | 26.7% |
| 🟢 NIEDRIG | 22 | 21.8% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [d9cb9379692b74…](https://bazaar.abuse.ch/sample/d9cb9379692b74111d9e0a1759d0c85c433a385d0b75986c51e8f24f9b277df9/) | Mirai | Botnet/IoT | **87.6** | 🔴 KRITISCH | 4.0% | ⚠️ KAUM ERKANNT | ✗ |
| [b5b83402e2c57c…](https://bazaar.abuse.ch/sample/b5b83402e2c57c9374ff16857999df428c0b86d1e126010c5197c7141c32102f/) | AsyncRAT | RAT | **87.5** | 🔴 KRITISCH | – | – | ? |
| [8bf84434fb2507…](https://bazaar.abuse.ch/sample/8bf84434fb25078851ab93d7337c2f68998a69324837b5548b2d2cae45236922/) | NetSupport | RAT | **86.7** | 🔴 KRITISCH | – | – | ? |
| [de95d0b4eb6492…](https://bazaar.abuse.ch/sample/de95d0b4eb6492917a564fc3948b4b489255b1a80824d357b400cab72b584f05/) | Mirai | Botnet/IoT | **84.5** | 🔴 KRITISCH | – | – | ? |
| [439f470fefb097…](https://bazaar.abuse.ch/sample/439f470fefb09771f32c08a701601034deb2841fdc07a0443464d651ec312ecb/) | unbekannt | Backdoor | **84.3** | 🔴 KRITISCH | – | – | ? |
| [1f7ba78fad4112…](https://bazaar.abuse.ch/sample/1f7ba78fad4112b28835e509d44c4930572e94d353a5dfa9229f617c708fe6a6/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |
| [f34d9133795807…](https://bazaar.abuse.ch/sample/f34d91337958070b88a66ff9883cf5b1a01e19482543354818230a1c5f473e7b/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |
| [18fb8e51af1be9…](https://bazaar.abuse.ch/sample/18fb8e51af1be9c1b3c0c024f1f1dde8599356d26298ffe018307824d241c690/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |
| [217d001fcd6c9d…](https://bazaar.abuse.ch/sample/217d001fcd6c9dd56ef79bbb10364737629dca9b8cdf4b163611e60f356cbbf1/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |
| [b36f8b062949c3…](https://bazaar.abuse.ch/sample/b36f8b062949c36abdfc40ab9fdaee9fec1ca480533df0d3502f0136e3c93d4e/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.0% Erkennungsrate (6826/8426 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.0% | 6826/8426 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.5% | 6529/8426 |
| 6 | Ad-Aware | 75.0% | 3/4 |
| 7 | Kaspersky | 74.9% | 6310/8425 |
| 8 | Google | 71.3% | 6003/8422 |
| 9 | Rising | 68.6% | 5784/8426 |
| 10 | Varist | 66.0% | 5562/8421 |
| 11 | Tencent | 65.0% | 5334/8200 |
| 12 | Avast | 64.7% | 5445/8422 |
| 13 | AVG | 64.7% | 5445/8421 |
| 14 | Tamiza | 62.4% | 83/133 |
| 15 | huorong | 61.1% | 5144/8417 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 52 | 51.5% |
| 🪟 Windows | 36 | 35.6% |
| ❓ Unbekannt | 5 | 5.0% |
| 🤖 Android | 4 | 4.0% |
| 🍎 macOS | 4 | 4.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 94 | 93.1% |
| APK-Sideloading | 4 | 4.0% |
| C2 / Nachladen | 2 | 2.0% |
| Drive-By / Exploit-Kit | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 54 | 53.5% |
| 2 | 🇺🇸 US | 15 | 14.9% |
| 3 | 🇫🇷 FR | 13 | 12.9% |
| 4 | 🇭🇺 HU | 8 | 7.9% |
| 5 | 🇳🇱 NL | 6 | 5.9% |
| 6 | 🌐 MY | 1 | 1.0% |
| 7 | 🇮🇹 IT | 1 | 1.0% |
| 8 | 🇺🇦 UA | 1 | 1.0% |
| 9 | 🇷🇴 RO | 1 | 1.0% |
| 10 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 23 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 19 |
| Lateral Movement | 19 |
| Impact | 2 |
| Command and Control | 2 |
| Execution | 1 |
| Collection | 1 |

<details><summary>d9cb9379692b74111d9e… – Mirai | 🔴 KRITISCH 87.6/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>b5b83402e2c57c9374ff… – AsyncRAT | 🔴 KRITISCH 87.5/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Execution | [T1059](https://attack.mitre.org/techniques/T1059/) | Command and Scripting Interpreter |

</details>
<details><summary>8bf84434fb25078851ab… – NetSupport | 🔴 KRITISCH 86.7/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1219](https://attack.mitre.org/techniques/T1219/) | Remote Access Software |
| Collection | [T1113](https://attack.mitre.org/techniques/T1113/) | Screen Capture |

</details>
<details><summary>de95d0b4eb6492917a56… – Mirai | 🔴 KRITISCH 84.5/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [d9cb9379692b74111d9e…](https://bazaar.abuse.ch/sample/d9cb9379692b74111d9e0a1759d0c85c433a385d0b75986c51e8f24f9b277df9/)

- **Familie:** Mirai
- **Erkannt von:** 3 von 74 Engines (4.0%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** Linux.DownLoader.3865
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (3/74):**

| Engine | Erkannter Name |
|--------|----------------|
| DrWeb | `Linux.DownLoader.3865` |
| Google | `Detected` |
| Ikarus | `Trojan.Linux.Mirai` |

### [3d7f6767054709e5d4ab…](https://bazaar.abuse.ch/sample/3d7f6767054709e5d4abe9a290f362db20040b1514cc63628942548dcab5e3d1/)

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
| Skyhigh | `Prometei!CD01B988BBB3` |
| Tamiza | `Backdoor:Linux/CoinMiner.T1` |
| Tencent | `Backdoor.Linux.Prometei.c` |
| VIPRE | `Trojan.Linux.Prometei.118` |
| Varist | `E64/PrometeiS.C` |
| huorong | `Trojan/Prometei.c` |

### [3bffb04ee0935c7e1ba0…](https://bazaar.abuse.ch/sample/3bffb04ee0935c7e1ba0dda1b92a714133fe0e057810a91abaf8476a16e4c1f0/)

- **Familie:** Mirai
- **Erkannt von:** 24 von 74 Engines (32.4%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Possible_MIRAI.SMLBO22
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (24/74):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:Mirai-CNG [Trj]` |
| AhnLab-V3 | `Linux/Exploit01.Exp` |
| Avast | `ELF:Mirai-CNG [Trj]` |
| Avast-Mobile | `ELF:Mirai-UM [Trj]` |
| Avira | `TR/LINUX.Mirai.CNG` |
| ClamAV | `Unix.Dropper.Mirai-9977145-0` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.Exploit.CVE-2017-17215.11` |
| ESET-NOD32 | `Linux/Mirai.VQ trojan` |
| Elastic | `Linux.Exploit.CVE.2017.17215` |
| F-Secure | `Trojan.TR/LINUX.Mirai.CNG` |
| Fortinet | `ELF/Mirai.BWR!tr` |
| Google | `Detected` |
| Ikarus | `Backdoor.Linux.Mirai` |
| Kaspersky | `HEUR:Exploit.Linux.CVE-2017-17215.a` |
| MaxSecure | `Backdoor.W32.300821.Linux.Mirai.b.YR` |
| Microsoft 🛡️ | `DDoS:Linux/Gafgyt.YA!MTB` |
| Rising | `Exploit.CVE-2017-17215!1.103D2 (CLASSIC)` |
| SentinelOne | `Static AI - Malicious ELF` |
| Tamiza | `Trojan:Linux/IotBotnet.T3` |
| TrendMicro | `Possible_MIRAI.SMLBO22` |
| TrendMicro-HouseCall | `Possible_MIRAI.SMLBO22` |
| Varist | `E64/Mirai.EN.gen!Camelot` |
| huorong | `Exploit/Linux.CVE-2017-17215.a` |

### [f1fc20018b01f9d93558…](https://bazaar.abuse.ch/sample/f1fc20018b01f9d935585f67f3e368520b245fc3b57d33d86c813569f2940585/)

- **Familie:** Prometei
- **Erkannt von:** 35 von 74 Engines (47.3%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Trojan.Linux.Prometei.7
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Trojan.Linux.Prometei.7`

**Erkennende Engines (35/74):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Trojan.Linux.Prometei.7` |
| AVG | `ELF:Prometei-C [Trj]` |
| AhnLab-V3 | `Trojan/Linux.Prometei.SE260` |
| Antiy-AVL | `Trojan[Backdoor]/Linux.Prometei` |
| Arcabit | `Trojan.Linux.Prometei.7` |
| Avast | `ELF:Prometei-C [Trj]` |
| Avast-Mobile | `ELF:Prometei-B [Trj]` |
| BitDefender 🛡️ | `Trojan.Linux.Prometei.7` |
| CTX | `elf.trojan.prometei` |
| ClamAV | `Unix.Trojan.Prometei-10042489-0` |
| DrWeb | `Linux.BackDoor.Prometei.12` |
| ESET-NOD32 | `Linux/Prometei.B trojan` |
| Emsisoft | `Trojan.Linux.Prometei.7 (B)` |
| Fortinet | `Linux/Prometei.B!tr` |
| GData | `Trojan.Linux.Prometei.7` |
| Google | `Detected` |
| Ikarus | `Trojan.Linux.Prometei` |
| Jiangmin | `Backdoor.Linux.jbew` |
| Kaspersky | `HEUR:Backdoor.Linux.Prometei.a` |
| McAfeeD | `Trojan:Win/Prometei.P` |
| MicroWorld-eScan | `Trojan.Linux.Prometei.7` |
| Microsoft 🛡️ | `Backdoor:Linux/Prometei.B!MTB` |
| Rising | `Backdoor.Prometei/Linux!1.DBE7 (CLASSIC)` |
| SentinelOne | `Static AI - Malicious ELF` |
| Sophos | `Linux/Bdoor-BIT` |
| Symantec | `Linux.Prometei!g1` |
| Tamiza | `Backdoor:Linux/Prometei.A` |
| Tencent | `Trojan.Linux.Prometei.ca` |
| VBA32 | `Trojan.Linux.Multiverze` |
| VIPRE | `Trojan.Linux.Prometei.7` |
| Varist | `E32/Prometei.B.gen!Eldorado` |
| Zillya | `Trojan.Prometei.Linux.27` |
| ZoneAlarm | `Linux/Bdoor-BIT` |
| alibabacloud | `Miner:Win/Prometei.8f0d9748` |
| huorong | `Trojan/Prometei.g` |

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

- **elf** (30×)
- **exe** (29×)
- **Mirai** (19×)
- **sh** (16×)
- **honeypot** (16×)
- **Prometei** (11×)
- **ValleyRAT** (8×)
- **dll** (6×)
- **Polygon** (6×)
- **Winos4.0** (6×)
- **minecraft** (5×)
- **pork-relay** (5×)
- **stealer** (5×)
- **rat** (5×)
- **cowrie** (5×)

## Änderungen – 24h-Vergleich

- ↓ **unbekannt** -3 (57→54)
- ↓ **Mirai** -5 (24→19)
- ↑ **Prometei** +7 (4→11)
- ↑ **RustyStealer** +1 (1→2)
- ↑ **Hajime** +1 (1→2)
- neu: **CoinMiner** (2)
- neu: **ClaritasRAT** (1)
- neu: **TeaHackRAT** (1)
- neu: **AnonStealer** (1)
- neu: **NRTHRAT** (1)
- weg: **FunStealer** (war 10)

## Änderungen – 7d-Vergleich

- ↑ **unbekannt** +4 (50→54)
- ↓ **Mirai** -4 (23→19)
- ↑ **Prometei** +6 (5→11)
- neu: **RustyStealer** (2)
- neu: **Hajime** (2)
- ↑ **CoinMiner** +1 (1→2)
- neu: **ClaritasRAT** (1)
- neu: **TeaHackRAT** (1)
- neu: **AnonStealer** (1)
- neu: **NRTHRAT** (1)
- weg: **VisionBot** (war 8)
- weg: **FunStealer** (war 3)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 6.459 MB |
| σ Dateigröße | 24.164 MB |
| Ø Risiko-Score | 58.9/100 |
| Ø Klassifikations-Konfidenz | 57.8% |
| Samples mit VT | 5/101 |
| Samples mit MITRE | 23/101 |
| Eindeutige Familien | 17 |
| Eindeutige Tags | 72 |
| Unbekannte Familien | 22 (21.8%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 20:15 | [cfc208eab71e…](https://bazaar.abuse.ch/sample/cfc208eab71e9a3dd19ace55628d32a49cfed458730905f1e8e072ca2c44f892/) | `sh` | unbekannt | 32.7 | – | – | 🇩🇪DE |
| 20:15 | [a63e32d5011d…](https://bazaar.abuse.ch/sample/a63e32d5011da275c431f63b6e73241603ca1170f57919ed8bf085e392631e31/) | `sh` | unbekannt | 32.7 | – | – | 🇩🇪DE |
| 20:15 | [66fd9453bda9…](https://bazaar.abuse.ch/sample/66fd9453bda91926e5b0bb21a2290b49179d51ac1b4ccbf2f75a6aa2381bd0f4/) | `sh` | unbekannt | 32.7 | – | – | 🇩🇪DE |
| 20:15 | [1267aa73c562…](https://bazaar.abuse.ch/sample/1267aa73c5623b211a9a9c8a895cf411fc45e5153a00f62f147630d5eeb78e3f/) | `elf` | unbekannt | 43.3 | – | – | 🇩🇪DE |
| 20:13 | [2412001ebab7…](https://bazaar.abuse.ch/sample/2412001ebab7d602f976f63f63c9fc9104613bcd90448bf8cd133ba44f1c7658/) | `sh` | unbekannt | 32.7 | – | – | 🇩🇪DE |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 22.12.2026 20:16 UTC*