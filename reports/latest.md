# MalwareBazaar – 01.12.2026 01:25 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `c7937a0589cfc76c51ef…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **32** |
| Höchster Score | **90.7/100** – 4718d7903ba81688… |
| Häufigste Familie | **unbekannt** (63x) |
| Häufigster Typ | **elf** (47x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 5 Samples |
| MITRE gemappt | 22 Samples |
| Ø Dateigröße | 5.60 MB (σ=16.41) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 47 | 46.5%  █████████ |
| `zip` | 23 | 22.8%  ████ |
| `exe` | 18 | 17.8%  ███ |
| `macho` | 6 | 5.9%  █ |
| `jar` | 2 | 2.0%   |
| `vhdx` | 1 | 1.0%   |
| `bat` | 1 | 1.0%   |
| `sys` | 1 | 1.0%   |
| `zsh` | 1 | 1.0%   |
| `apk` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 63 | 62.4% |
| 2 | Mirai | 22 | 21.8% |
| 3 | Prometei | 12 | 11.9% |
| 4 | Gh0stRAT | 1 | 1.0% |
| 5 | Yogi | 1 | 1.0% |
| 6 | SilentNet | 1 | 1.0% |
| 7 | ConnectWise | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Andere / Unbekannt | 29 | 28.7% | 20% |
| Linux-Malware | 23 | 22.8% | 45% |
| Botnet/IoT | 22 | 21.8% | 95% |
| Windows-Malware | 11 | 10.9% | 35% |
| Infostealer | 6 | 5.9% | 75% |
| Trojaner | 3 | 3.0% | 65% |
| Backdoor | 3 | 3.0% | 82% |
| Loader | 1 | 1.0% | 75% |
| Skript/Dropper | 1 | 1.0% | 35% |
| RAT | 1 | 1.0% | 75% |
| Android-Malware | 1 | 1.0% | 45% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 32 | 31.7% |
| 🟠 HOCH | 4 | 4.0% |
| 🟡 MITTEL | 35 | 34.7% |
| 🟢 NIEDRIG | 30 | 29.7% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [4718d7903ba816…](https://bazaar.abuse.ch/sample/4718d7903ba81688f33f79a8939342447d0ca754d4edc9d6c3e1d7b1e572340c/) | Gh0stRAT | Backdoor | **90.7** | 🔴 KRITISCH | – | – | ? |
| [003d5125cd100f…](https://bazaar.abuse.ch/sample/003d5125cd100f7b99fc894cd2f368a819e04550c507d905b33131d12ffc5373/) | Mirai | Botnet/IoT | **83.6** | 🔴 KRITISCH | – | – | ? |
| [f0ac73568d1db0…](https://bazaar.abuse.ch/sample/f0ac73568d1db001ed1fa3931b47050a57f53ce32e02e5b390c5fc0909641045/) | Mirai | Botnet/IoT | **83.5** | 🔴 KRITISCH | – | – | ? |
| [afe86aa209c139…](https://bazaar.abuse.ch/sample/afe86aa209c1397df1410f972200dfa96eb03f5fad8303ad1029f3a9eaac66e2/) | Mirai | Botnet/IoT | **83.1** | 🔴 KRITISCH | – | – | ? |
| [e0a21af931fb0e…](https://bazaar.abuse.ch/sample/e0a21af931fb0eb423add7e1934661f658e65e7c2a85ed1f723fde04413e5a6b/) | Mirai | Botnet/IoT | **83.0** | 🔴 KRITISCH | – | – | ? |
| [7ff2903fc37092…](https://bazaar.abuse.ch/sample/7ff2903fc370929eb9f16506ae83dd2368bf9a37cd1ad30011b45a7b0004c7c3/) | Mirai | Botnet/IoT | **82.8** | 🔴 KRITISCH | – | – | ? |
| [a703a35bd40a33…](https://bazaar.abuse.ch/sample/a703a35bd40a3355351fc6f927c9ad8f381a649a858505b8049c261d49050a55/) | unbekannt | Backdoor | **82.3** | 🔴 KRITISCH | – | – | ? |
| [0afc1d00a74741…](https://bazaar.abuse.ch/sample/0afc1d00a74741fb8859014025d9ac015c38b12417a8f603c34bdaead4fa50cd/) | Mirai | Botnet/IoT | **82.2** | 🔴 KRITISCH | – | – | ? |
| [593c70508a0ae7…](https://bazaar.abuse.ch/sample/593c70508a0ae71f7bbd239eb87f66f0ee697e2a9e9a234afce961663cade493/) | Mirai | Botnet/IoT | **82.1** | 🔴 KRITISCH | – | – | ? |
| [347244928868e5…](https://bazaar.abuse.ch/sample/347244928868e572b71db26d0095bc043d8e8799e21e31bd2816a0192abf31ef/) | Mirai | Botnet/IoT | **82.0** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.2% Erkennungsrate (6667/8208 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.0% | 23/25 |
| 2 | Microsoft 🛡️ | 81.2% | 6667/8208 |
| 3 | McAfee-GW-Edition | 80.0% | 4/5 |
| 4 | MAX | 80.0% | 8/10 |
| 5 | ESET-NOD32 | 77.5% | 6364/8208 |
| 6 | Kaspersky | 75.4% | 6188/8207 |
| 7 | Ad-Aware | 75.0% | 3/4 |
| 8 | Google | 71.3% | 5851/8204 |
| 9 | Rising | 68.7% | 5639/8208 |
| 10 | Varist | 66.2% | 5427/8203 |
| 11 | Tencent | 65.3% | 5216/7982 |
| 12 | Avast | 65.1% | 5339/8204 |
| 13 | AVG | 65.1% | 5339/8203 |
| 14 | McAfeeD | 61.3% | 5023/8200 |
| 15 | huorong | 61.1% | 5011/8200 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 48 | 47.5% |
| 📦 Archiv | 23 | 22.8% |
| 🪟 Windows | 19 | 18.8% |
| 🍎 macOS | 6 | 5.9% |
| ❓ Unbekannt | 4 | 4.0% |
| 🤖 Android | 1 | 1.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 99 | 98.0% |
| MaaS-Loader | 1 | 1.0% |
| APK-Sideloading | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇺🇸 US | 27 | 26.7% |
| 2 | 🇩🇪 DE | 23 | 22.8% |
| 3 | 🇸🇬 SG | 20 | 19.8% |
| 4 | 🇭🇺 HU | 12 | 11.9% |
| 5 | 🇫🇷 FR | 5 | 5.0% |
| 6 | 🇨🇿 CZ | 5 | 5.0% |
| 7 | 🇪🇸 ES | 5 | 5.0% |
| 8 | 🇳🇱 NL | 1 | 1.0% |
| 9 | 🌐 FI | 1 | 1.0% |
| 10 | 🇧🇷 BR | 1 | 1.0% |
| 11 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 22 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 22 |
| Lateral Movement | 22 |

<details><summary>003d5125cd100f7b99fc… – Mirai | 🔴 KRITISCH 83.6/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>f0ac73568d1db001ed1f… – Mirai | 🔴 KRITISCH 83.5/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>afe86aa209c1397df141… – Mirai | 🔴 KRITISCH 83.1/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>e0a21af931fb0eb423ad… – Mirai | 🔴 KRITISCH 83.0/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [e35b2437ee53e20b5998…](https://bazaar.abuse.ch/sample/e35b2437ee53e20b5998b20ef391ab940331997076afcd0b5e47ee61fa8fc2ff/)

- **Familie:** Prometei
- **Erkannt von:** 31 von 72 Engines (43.1%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Trojan.Linux.Prometei.118
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Trojan.Linux.Prometei.118`

**Erkennende Engines (31/72):**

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
| Microsoft 🛡️ | `Trojan:Linux/Coinminer.B` |
| Rising | `Backdoor.Prometei/Linux!1.DBE7 (CLASSIC)` |
| SentinelOne | `Static AI - Malicious ELF` |
| Skyhigh | `Prometei!9CC93C988C4B` |
| Tencent | `Backdoor.Linux.Prometei.c` |
| VIPRE | `Trojan.Linux.Prometei.118` |
| Varist | `E64/PrometeiS.C` |
| huorong | `Trojan/Prometei.c` |

### [7b4207c93e57939fd5e8…](https://bazaar.abuse.ch/sample/7b4207c93e57939fd5e81228c224a8ec4f84abfb4f306091ff54c8cce2cbc450/)

- **Familie:** Mirai
- **Erkannt von:** 16 von 72 Engines (22.2%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:MiraiDownloader-BA [Drp]
- **VT-Reputation:** -12
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (16/72):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:MiraiDownloader-BA [Drp]` |
| AhnLab-V3 | `Downloader/Linux.Mirai.XE119` |
| Avast | `ELF:MiraiDownloader-BA [Drp]` |
| Avast-Mobile | `ELF:MiraiDownloader-QZ [Drp]` |
| Avira | `DR/LINUX.MiraiDown.BA` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.DownLoader.598` |
| ESET-NOD32 | `Linux/TrojanDownloader.Mirai.AF trojan` |
| F-Secure | `Dropper.DR/LINUX.MiraiDown.BA` |
| Google | `Detected` |
| Ikarus | `Trojan-Downloader.Linux.Mirai` |
| Jiangmin | `TrojanDownloader.Linux.alh` |
| Kaspersky | `HEUR:Trojan-Downloader.Linux.Mirai.d` |
| Microsoft 🛡️ | `TrojanDownloader:Linux/Mirai.H!MTB` |
| VirIT | `Linux.DownLoader.XA` |
| huorong | `Trojan/Linux.Mirai.t` |

### [1de41c77407c979c3589…](https://bazaar.abuse.ch/sample/1de41c77407c979c3589aa5ec2694b4159a9a2ab92905cc292c34bbe2e09f1a3/)

- **Familie:** Yogi
- **Erkannt von:** 28 von 75 Engines (37.3%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Gen:Variant.Yogi.110416
- **VT-Reputation:** -1
- **Microsoft Defender:** ✓ **JA** – `Gen:Variant.Yogi.110416`

**Erkennende Engines (28/75):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Gen:Variant.Yogi.110416` |
| APEX | `Malicious` |
| AVG | `Win32:Agent-BEUO [Rtk]` |
| Antiy-AVL | `Trojan[Rootkit]/Win64.Agent` |
| Arcabit | `Trojan.Yogi.D1AF50` |
| Avast | `Win32:Agent-BEUO [Rtk]` |
| Avira | `RKIT/W32.Agent.BEUO` |
| BitDefender 🛡️ | `Gen:Variant.Yogi.110416` |
| Bkav | `W32.Malware.518BF8E4` |
| CTX | `sys.unknown.yogi` |
| ClamAV | `Win.Trojan.Farfli-10038351-0` |
| Cynet | `Malicious (score: 99)` |
| DeepInstinct | `MALICIOUS` |
| ESET-NOD32 | `Win64/Rootkit.Agent.AJ trojan` |
| Elastic | `malicious (high confidence)` |
| Emsisoft | `Gen:Variant.Yogi.110416 (B)` |
| F-Secure | `Trojan.RKIT/W32.Agent.BEUO` |
| GData | `Gen:Variant.Yogi.110416` |
| Google | `Detected` |
| McAfeeD | `ti!1DE41C77407C` |
| MicroWorld-eScan | `Gen:Variant.Yogi.110416` |
| Microsoft 🛡️ | `Trojan:Win32/Wacatac.C!ml` |
| Rising | `Malware.Undefined!8.C (TFE:4:ADYJmpJmb3L)` |
| Sophos | `ATK/Hidden-RTK` |
| Tencent | `Malware.Win32.Gencirc.14b74396` |
| VIPRE | `Gen:Variant.Yogi.110416` |
| ZoneAlarm | `ATK/Hidden-RTK` |
| huorong | `Rootkit/KillAV.i` |

### [3c9af377efc3f5054dfa…](https://bazaar.abuse.ch/sample/3c9af377efc3f5054dfa649437966af112676ab5cc7be7d24da0c4f22762210d/)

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
| Sangfor | `Backdoor.Linux.Prometei.V9bu` |
| SentinelOne | `Static AI - Malicious ELF` |
| Sophos | `Mal/Generic-S` |
| Symantec | `Trojan.Promete!ATN` |
| Tencent | `Backdoor.Linux.Prometei.c` |
| TrendMicro | `Backdoor.Linux.PROMETEI.USBLKU26` |
| TrendMicro-HouseCall | `Backdoor.Linux.PROMETEI.USBLKU26` |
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

- **elf** (31×)
- **zip** (23×)
- **Mirai** (22×)
- **exe** (19×)
- **contains-pe** (16×)
- **Prometei** (12×)
- **ClickFix** (7×)
- **Foxveil** (7×)
- **macOS** (7×)
- **AMOS** (6×)
- **Mach-O** (6×)
- **macho** (6×)
- **honeypot** (6×)
- **cowrie** (5×)
- **fake-skill** (5×)

## Änderungen – 24h-Vergleich

- ↑ **unbekannt** +19 (44→63)
- ↑ **Mirai** +11 (11→22)
- ↑ **Prometei** +2 (10→12)
- neu: **Gh0stRAT** (1)
- neu: **Yogi** (1)
- neu: **SilentNet** (1)
- weg: **njrat** (war 2)
- weg: **AMOS** (war 2)
- weg: **RemcosRAT** (war 4)
- weg: **AgentTesla** (war 4)
- weg: **Formbook** (war 2)

## Änderungen – 7d-Vergleich

- ↑ **unbekannt** +25 (38→63)
- ↑ **Mirai** +6 (16→22)
- ↑ **Prometei** +4 (8→12)
- neu: **Gh0stRAT** (1)
- neu: **Yogi** (1)
- ↓ **ConnectWise** -1 (2→1)
- weg: **Snowlight** (war 4)
- weg: **WARDENStealer** (war 2)
- weg: **EasyShell** (war 2)
- weg: **CatStorm** (war 3)
- weg: **RemcosRAT** (war 2)
- weg: **FunStealer** (war 3)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 5.597 MB |
| σ Dateigröße | 16.413 MB |
| Ø Risiko-Score | 51.4/100 |
| Ø Klassifikations-Konfidenz | 51.6% |
| Samples mit VT | 5/101 |
| Samples mit MITRE | 22/101 |
| Eindeutige Familien | 7 |
| Eindeutige Tags | 48 |
| Unbekannte Familien | 29 (28.7%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 01:07 | [fdc246e4b769…](https://bazaar.abuse.ch/sample/fdc246e4b769334736b52f9fb3e75e86556c17111df9fae7cdb361b2783a491d/) | `elf` | unbekannt | 43.1 | – | – | 🇫🇷FR |
| 01:06 | [74260ebcc347…](https://bazaar.abuse.ch/sample/74260ebcc34735a5e87ffd435128425f48a0120f6346b54beef0d21a235aa796/) | `elf` | unbekannt | 43.1 | – | – | 🇳🇱NL |
| 01:06 | [9f10d6ac5d5e…](https://bazaar.abuse.ch/sample/9f10d6ac5d5e1689cf4363f62b2b1ef01edec2cd5af3c91a593f854a08e5e775/) | `elf` | unbekannt | 43.1 | – | – | 🇫🇷FR |
| 01:04 | [dfe7f2f2739a…](https://bazaar.abuse.ch/sample/dfe7f2f2739a01e3db345e7de1310aa272f81882c1621c661d25eba3f98ecae1/) | `macho` | unbekannt | 32.4 | – | – | 🇺🇸US |
| 01:02 | [c935b2a1a2ce…](https://bazaar.abuse.ch/sample/c935b2a1a2cec37a1d1d4114798b1e4a0383da6d796d2b74201a56160be80b8a/) | `macho` | unbekannt | 32.4 | – | – | 🇺🇸US |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 01.12.2026 01:25 UTC*