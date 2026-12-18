# MalwareBazaar – 18.12.2026 04:31 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `9052573ef6bc5a1d9b49…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **39** |
| Höchster Score | **88.8/100** – 6f7443423bd9b54f… |
| Häufigste Familie | **unbekannt** (47x) |
| Häufigster Typ | **elf** (92x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 5 Samples |
| MITRE gemappt | 39 Samples |
| Ø Dateigröße | 0.44 MB (σ=0.81) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 92 | 91.1%  ██████████████████ |
| `gz` | 3 | 3.0%   |
| `js` | 2 | 2.0%   |
| `exe` | 2 | 2.0%   |
| `sh` | 2 | 2.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 47 | 46.5% |
| 2 | Mirai | 38 | 37.6% |
| 3 | Prometei | 10 | 9.9% |
| 4 | RemcosRAT | 1 | 1.0% |
| 5 | Expiro | 1 | 1.0% |
| 6 | Linux/Dldr-WW | 1 | 1.0% |
| 7 | Downloader-FCSM!6505BCAA6422 | 1 | 1.0% |
| 8 | ELF:Downloader-BP [Trj] | 1 | 1.0% |
| 9 | Tofsee | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Linux-Malware | 51 | 50.5% | 45% |
| Botnet/IoT | 38 | 37.6% | 95% |
| Andere / Unbekannt | 4 | 4.0% | 20% |
| Loader | 3 | 3.0% | 65% |
| Trojaner | 2 | 2.0% | 65% |
| RAT | 1 | 1.0% | 95% |
| Skript/Dropper | 1 | 1.0% | 35% |
| Windows-Malware | 1 | 1.0% | 35% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 39 | 38.6% |
| 🟠 HOCH | 5 | 5.0% |
| 🟡 MITTEL | 53 | 52.5% |
| 🟢 NIEDRIG | 4 | 4.0% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [6f7443423bd9b5…](https://bazaar.abuse.ch/sample/6f7443423bd9b54f6cfd7079a8d4a57ed2c2d26a7e0cb6d6bb5525c95c633305/) | RemcosRAT | RAT | **88.8** | 🔴 KRITISCH | – | – | ? |
| [1b3da46f0c884a…](https://bazaar.abuse.ch/sample/1b3da46f0c884abad07020669a3bcd6da8b8cbfb7ebacafe9598e3ea94593289/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [1bf308c89f31e5…](https://bazaar.abuse.ch/sample/1bf308c89f31e5df6f2d30fb120800f8e034dbe152ccc51c617729a5997c63bd/) | Mirai | Botnet/IoT | **83.6** | 🔴 KRITISCH | – | – | ? |
| [0d30fe148aaefe…](https://bazaar.abuse.ch/sample/0d30fe148aaefee8fa1a64573c2879a68d932cf6863ecceafd4718fb7357f114/) | Mirai | Botnet/IoT | **82.7** | 🔴 KRITISCH | – | – | ? |
| [2a86691e5c8b2d…](https://bazaar.abuse.ch/sample/2a86691e5c8b2dc666a7f4532cfe2b6f505deae38234568eaa97688212b58dc0/) | Mirai | Botnet/IoT | **82.7** | 🔴 KRITISCH | – | – | ? |
| [89b68c5516cc9b…](https://bazaar.abuse.ch/sample/89b68c5516cc9b48e97f0b47fcf21a835211b9ac691c21e6bd8a2d0397b8b4cd/) | Mirai | Botnet/IoT | **82.6** | 🔴 KRITISCH | – | – | ? |
| [efaa6b39b0d705…](https://bazaar.abuse.ch/sample/efaa6b39b0d705ba1c4f6d263bdb0ee19e47c02aa55c4a320c26ec2d81edbb4a/) | Mirai | Botnet/IoT | **82.4** | 🔴 KRITISCH | – | – | ? |
| [2330280069fc5e…](https://bazaar.abuse.ch/sample/2330280069fc5ea47c0149cd53db47e55e6d1a310a0e5c53ce513f5f643b2d55/) | Mirai | Botnet/IoT | **82.4** | 🔴 KRITISCH | – | – | ? |
| [26da36ce357e43…](https://bazaar.abuse.ch/sample/26da36ce357e43c33a1c88735393e0f5f89f2d1231757d5cabc3a08bdf25fbd8/) | Mirai | Botnet/IoT | **82.3** | 🔴 KRITISCH | – | – | ? |
| [85fc52322a9e0c…](https://bazaar.abuse.ch/sample/85fc52322a9e0c8ae0869331031896328bb8cc8ef461c7093159249f9c21ad5b/) | Mirai | Botnet/IoT | **82.3** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.0% Erkennungsrate (6768/8352 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.0% | 6768/8352 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.5% | 6469/8352 |
| 6 | Kaspersky | 75.2% | 6280/8351 |
| 7 | Ad-Aware | 75.0% | 3/4 |
| 8 | Google | 71.2% | 5946/8348 |
| 9 | Rising | 68.6% | 5728/8352 |
| 10 | Varist | 66.1% | 5516/8347 |
| 11 | Tencent | 65.2% | 5302/8126 |
| 12 | Avast | 64.7% | 5403/8348 |
| 13 | AVG | 64.7% | 5403/8347 |
| 14 | Tamiza | 61.7% | 37/60 |
| 15 | huorong | 61.2% | 5106/8343 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 94 | 93.1% |
| ❓ Unbekannt | 5 | 5.0% |
| 🪟 Windows | 2 | 2.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 99 | 98.0% |
| Drive-By / Exploit-Kit | 2 | 2.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇺🇸 US | 51 | 50.5% |
| 2 | 🇩🇪 DE | 46 | 45.5% |
| 3 | 🇨🇭 CH | 2 | 2.0% |
| 4 | 🌐 TH | 1 | 1.0% |
| 5 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 39 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 38 |
| Lateral Movement | 38 |
| Command and Control | 1 |
| Collection | 1 |

<details><summary>6f7443423bd9b54f6cfd… – RemcosRAT | 🔴 KRITISCH 88.8/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>1b3da46f0c884abad070… – Mirai | 🔴 KRITISCH 84.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>1bf308c89f31e5df6f2d… – Mirai | 🔴 KRITISCH 83.6/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>0d30fe148aaefee8fa1a… – Mirai | 🔴 KRITISCH 82.7/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>2a86691e5c8b2dc666a7… – Mirai | 🔴 KRITISCH 82.7/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [1c12974eba3837c663e8…](https://bazaar.abuse.ch/sample/1c12974eba3837c663e87042c8add47250ee7eeb09f825096d15674cb226681e/)

- **Familie:** Linux/Dldr-WW
- **Erkannt von:** 23 von 73 Engines (31.5%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Linux/Dldr-WW
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (23/73):**

| Engine | Erkannter Name |
|--------|----------------|
| Antiy-AVL | `Trojan/Linux.SAgnt` |
| Avast-Mobile | `ELF:Downloader-BR [Drp]` |
| Avira | `TR/LINUX.Downloade.BP` |
| ClamAV | `Unix.Downloader.Generic-10032902-0` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.DownLoader.2235` |
| ESET-NOD32 | `Linux/TrojanDownloader.Agent.IT trojan` |
| Elastic | `Linux.Generic.Threat` |
| F-Secure | `Trojan.TR/LINUX.Downloade.BP` |
| Fortinet | `ELF/Agent.IT!tr` |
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

### [825df3148386f47f5c03…](https://bazaar.abuse.ch/sample/825df3148386f47f5c0339ed235aebc1925b075b166bfb3c0a6ec72bba45d4c1/)

- **Familie:** Downloader-FCSM!6505BCAA6422
- **Erkannt von:** 28 von 73 Engines (38.4%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Downloader-FCSM!6505BCAA6422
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
| Skyhigh | `Downloader-FCSM!6505BCAA6422` |
| Sophos | `Linux/Dldr-WW` |
| Tamiza | `Backdoor:Linux/VShell.T1` |
| Tencent | `Trojan.Linux.Downloader.cbh` |
| TrellixENS | `Downloader-FCSM!6505BCAA6422` |
| Varist | `E32/Agent.BE.gen!Eldorado` |
| ZoneAlarm | `Linux/Dldr-WW` |
| alibabacloud | `Backdoor:Linux/Vshell.client.A` |
| huorong | `TrojanDownloader/Linux.Agent.ab!crit` |

### [698c7bbc14f9b3ec146d…](https://bazaar.abuse.ch/sample/698c7bbc14f9b3ec146d2a04dd82a943fd3e8b99191cf9ca839ad45f79277e9a/)

- **Familie:** ELF:Downloader-BP [Trj]
- **Erkannt von:** 27 von 73 Engines (37.0%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:Downloader-BP [Trj]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (27/73):**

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

### [e416933c860c3958816e…](https://bazaar.abuse.ch/sample/e416933c860c3958816ee0dcb82c6df63eb21099b5983ee93ba91d327e28930a/)

- **Familie:** Prometei
- **Erkannt von:** 35 von 73 Engines (47.9%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Trojan.Linux.Prometei.7
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Trojan.Linux.Prometei.7`

**Erkennende Engines (35/73):**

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
- **Erkannt von:** 28 von 73 Engines (38.4%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Trojan.GenericKD.82590750
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Trojan.GenericKD.82590750`

**Erkennende Engines (28/73):**

| Engine | Erkannter Name |
|--------|----------------|
| APEX | `Malicious` |
| Antiy-AVL | `Trojan/Win32.Ravartar` |
| Arcabit | `Trojan.Generic.D4EC3C1E` |
| BitDefender 🛡️ | `Trojan.GenericKD.82590750` |
| CTX | `exe.trojan.generic` |
| CrowdStrike | `win/malicious_confidence_60% (W)` |
| ESET-NOD32 | `Generik.NCOIXEB trojan` |
| Elastic | `malicious (high confidence)` |
| Emsisoft | `Trojan.GenericKD.82590750 (B)` |
| GData | `Win32.Trojan.Agent.USJKU2` |
| Google | `Detected` |
| Gridinsoft | `Trojan.Win32.Agent.cl` |
| Ikarus | `Trojan.SuspectCRC` |
| Kingsoft | `Win32.Troj.ravartar.v` |
| Lionic | `Trojan.Win32.Generic.4!c` |
| McAfeeD | `ti!9052573EF6BC` |
| MicroWorld-eScan | `Trojan.GenericKD.82590750` |
| Microsoft 🛡️ | `Trojan:Win32/Ravartar!rfn` |
| Panda | `Trj/PhxBzA.A` |
| Rising | `Trojan.Undefined!8.1327C (CLOUD)` |
| Sangfor | `Trojan.Win32.Agent.Vxr9` |
| Skyhigh | `BehavesLike.Win32.ObfuscatedPoly.wz` |
| Sophos | `Mal/Generic-S` |
| Symantec | `Trojan.Gen.MBT` |
| TrellixENS | `Artemis!DF37B018C2AC` |
| TrendMicro-HouseCall | `Trojan.Win32.Gen.TL0101LH26ZY` |
| Varist | `W32/ABTrojan.WEWW-7724` |
| alibabacloud | `Trojan:Win/Generik.NWXA!PC` |


## Top Tags

- **elf** (92×)
- **Mirai** (35×)
- **Prometei** (10×)
- **honeypot** (4×)
- **gafgyt** (3×)
- **mirai** (3×)
- **Torii** (3×)
- **archive** (3×)
- **gz** (3×)
- **js** (2×)
- **sh** (2×)
- **RemcosRAT** (1×)
- **Expiro** (1×)
- **exe** (1×)
- **trojan.mirai** (1×)

## Änderungen – 24h-Vergleich

- ↓ **unbekannt** -13 (60→47)
- ↑ **Mirai** +24 (14→38)
- ↑ **Prometei** +5 (5→10)
- neu: **RemcosRAT** (1)
- neu: **Expiro** (1)
- neu: **Linux/Dldr-WW** (1)
- neu: **Downloader-FCSM!6505BCAA6422** (1)
- neu: **ELF:Downloader-BP [Trj]** (1)
- weg: **VisionBot** (war 14)

## Änderungen – 7d-Vergleich

- ↓ **unbekannt** -6 (53→47)
- ↑ **Mirai** +12 (26→38)
- ↑ **Prometei** +5 (5→10)
- neu: **RemcosRAT** (1)
- neu: **Expiro** (1)
- neu: **Linux/Dldr-WW** (1)
- neu: **Downloader-FCSM!6505BCAA6422** (1)
- neu: **ELF:Downloader-BP [Trj]** (1)
- neu: **Tofsee** (1)
- weg: **VisionBot** (war 10)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 0.441 MB |
| σ Dateigröße | 0.808 MB |
| Ø Risiko-Score | 58.1/100 |
| Ø Klassifikations-Konfidenz | 64.1% |
| Samples mit VT | 5/101 |
| Samples mit MITRE | 39/101 |
| Eindeutige Familien | 9 |
| Eindeutige Tags | 16 |
| Unbekannte Familien | 4 (4.0%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 04:23 | [1b3da46f0c88…](https://bazaar.abuse.ch/sample/1b3da46f0c884abad07020669a3bcd6da8b8cbfb7ebacafe9598e3ea94593289/) | `elf` | Mirai | 84.4 | – | – | 🇺🇸US |
| 03:27 | [6f7443423bd9…](https://bazaar.abuse.ch/sample/6f7443423bd9b54f6cfd7079a8d4a57ed2c2d26a7e0cb6d6bb5525c95c633305/) | `js` | RemcosRAT | 88.8 | – | – | 🌐CH |
| 03:24 | [1bf308c89f31…](https://bazaar.abuse.ch/sample/1bf308c89f31e5df6f2d30fb120800f8e034dbe152ccc51c617729a5997c63bd/) | `elf` | Mirai | 83.6 | – | – | 🇺🇸US |
| 03:20 | [289bf09fbc85…](https://bazaar.abuse.ch/sample/289bf09fbc858a4c816e34b07b68124bfc620a328a073ed81ff22b2b7bd9fcfa/) | `js` | Expiro | 38.0 | – | – | 🌐TH |
| 03:02 | [fe6a94bc844c…](https://bazaar.abuse.ch/sample/fe6a94bc844cd2ee740a972207a6cb67dae002737bf02e4ec6a2366f82169b84/) | `elf` | unbekannt | 42.0 | – | – | 🇩🇪DE |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 18.12.2026 04:31 UTC*