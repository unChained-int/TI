# MalwareBazaar – 26.12.2026 05:04 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `93ef52eef6e78c673491…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **59** |
| Höchster Score | **96.3/100** – 7b8749dd344ddf31… |
| Häufigste Familie | **Mirai** (37x) |
| Häufigster Typ | **elf** (54x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 5 Samples |
| MITRE gemappt | 40 Samples |
| Ø Dateigröße | 2.31 MB (σ=4.68) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 54 | 53.5%  ██████████ |
| `exe` | 18 | 17.8%  ███ |
| `macho` | 12 | 11.9%  ██ |
| `apk` | 6 | 5.9%  █ |
| `jar` | 6 | 5.9%  █ |
| `dll` | 2 | 2.0%   |
| `msi` | 2 | 2.0%   |
| `sh` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | Mirai | 37 | 36.6% |
| 2 | unbekannt | 31 | 30.7% |
| 3 | Snowlight | 9 | 8.9% |
| 4 | VShell | 5 | 5.0% |
| 5 | ConnectWise | 3 | 3.0% |
| 6 | SNOWLIGHT | 3 | 3.0% |
| 7 | SilentNet | 3 | 3.0% |
| 8 | njrat | 2 | 2.0% |
| 9 | Prometei | 2 | 2.0% |
| 10 | SalatStealer | 2 | 2.0% |
| 11 | WannaCry | 1 | 1.0% |
| 12 | Blackmoon | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Botnet/IoT | 38 | 37.6% | 94% |
| Infostealer | 18 | 17.8% | 75% |
| Linux-Malware | 14 | 13.9% | 45% |
| Windows-Malware | 13 | 12.9% | 35% |
| Andere / Unbekannt | 5 | 5.0% | 20% |
| Loader | 4 | 4.0% | 70% |
| Android-Malware | 3 | 3.0% | 45% |
| Trojaner | 3 | 3.0% | 75% |
| RAT | 2 | 2.0% | 95% |
| Ransomware | 1 | 1.0% | 95% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 59 | 58.4% |
| 🟠 HOCH | 7 | 6.9% |
| 🟡 MITTEL | 30 | 29.7% |
| 🟢 NIEDRIG | 5 | 5.0% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [7b8749dd344ddf…](https://bazaar.abuse.ch/sample/7b8749dd344ddf31957170efc80a2182fa53414436e09b169a99f404bd88ffa3/) | WannaCry | Ransomware | **96.3** | 🔴 KRITISCH | – | – | ? |
| [8786115dd46f18…](https://bazaar.abuse.ch/sample/8786115dd46f18c46688370d2cb5c8a8c5522e68a039d0369e52bddf406c7e9b/) | njrat | RAT | **87.8** | 🔴 KRITISCH | – | – | ? |
| [1f5aea83b9f682…](https://bazaar.abuse.ch/sample/1f5aea83b9f682048582b7f05d4d87e00f549d8890e36714f70c3203f851219a/) | Mirai | Botnet/IoT | **84.0** | 🔴 KRITISCH | – | – | ? |
| [616dd65dc95a4e…](https://bazaar.abuse.ch/sample/616dd65dc95a4efaec07a2d4126e16f6cdd10b4c014c6ba526f76a0d782cfa1c/) | Mirai | Botnet/IoT | **84.0** | 🔴 KRITISCH | – | – | ? |
| [84153558fc703c…](https://bazaar.abuse.ch/sample/84153558fc703c2557538ed09c3760129c10af3393fa99f8af22335f86b5928c/) | Mirai | Botnet/IoT | **84.0** | 🔴 KRITISCH | – | – | ? |
| [212a82ec5875f5…](https://bazaar.abuse.ch/sample/212a82ec5875f50536ac94c2fea33a79c26820101cc44d92fc93bef2f4a99c34/) | Mirai | Botnet/IoT | **84.0** | 🔴 KRITISCH | – | – | ? |
| [6a43e31b95f094…](https://bazaar.abuse.ch/sample/6a43e31b95f094a66903abd1f93d5d3dfd3c152780476bff5c2071ee680ea0cd/) | Mirai | Botnet/IoT | **84.0** | 🔴 KRITISCH | – | – | ? |
| [db3b69ecbb8a58…](https://bazaar.abuse.ch/sample/db3b69ecbb8a58c9ede320a5aac8699c3f4f036adfce77e3ea4aa3852718bae7/) | Mirai | Botnet/IoT | **84.0** | 🔴 KRITISCH | – | – | ? |
| [54800b128c8d2d…](https://bazaar.abuse.ch/sample/54800b128c8d2dc9782c85c327ca12b1cc1a28824dd75b5407be54200790f08d/) | Mirai | Botnet/IoT | **84.0** | 🔴 KRITISCH | – | – | ? |
| [0333e42b1096aa…](https://bazaar.abuse.ch/sample/0333e42b1096aa3b2e8eb6c1097339660c6eb9ec8caf5a2aa6a7f13119369463/) | Mirai | Botnet/IoT | **84.0** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.0% Erkennungsrate (6870/8479 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.0% | 6870/8479 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.4% | 6566/8479 |
| 6 | Ad-Aware | 75.0% | 3/4 |
| 7 | Kaspersky | 74.8% | 6343/8478 |
| 8 | Google | 71.3% | 6041/8475 |
| 9 | Rising | 68.6% | 5819/8479 |
| 10 | Varist | 66.0% | 5595/8474 |
| 11 | Tamiza | 65.2% | 120/184 |
| 12 | Tencent | 65.0% | 5366/8253 |
| 13 | Avast | 64.7% | 5481/8475 |
| 14 | AVG | 64.7% | 5481/8474 |
| 15 | huorong | 61.1% | 5179/8470 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 60 | 59.4% |
| 🪟 Windows | 17 | 16.8% |
| 🍎 macOS | 12 | 11.9% |
| 🤖 Android | 6 | 5.9% |
| ❓ Unbekannt | 6 | 5.9% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 88 | 87.1% |
| APK-Sideloading | 6 | 5.9% |
| MaaS-Loader | 4 | 4.0% |
| Trojanisierte Software | 2 | 2.0% |
| Exploit / N-Day | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇺🇸 US | 41 | 40.6% |
| 2 | 🌐 UZ | 22 | 21.8% |
| 3 | 🇩🇪 DE | 19 | 18.8% |
| 4 | 🇫🇷 FR | 15 | 14.9% |
| 5 | 🇳🇱 NL | 3 | 3.0% |
| 6 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 40 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 38 |
| Lateral Movement | 38 |
| Command and Control | 2 |
| Collection | 2 |

<details><summary>8786115dd46f18c46688… – njrat | 🔴 KRITISCH 87.8/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>1f5aea83b9f682048582… – Mirai | 🔴 KRITISCH 84.0/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>616dd65dc95a4efaec07… – Mirai | 🔴 KRITISCH 84.0/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>84153558fc703c255753… – Mirai | 🔴 KRITISCH 84.0/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [d494aa553f1f95d32cd1…](https://bazaar.abuse.ch/sample/d494aa553f1f95d32cd106d3663d3a7747e6d9b650e13931f1fc53cb34a78f51/)

- **Familie:** Snowlight
- **Erkannt von:** 27 von 73 Engines (37.0%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:Downloader-BP [Trj]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (27/73):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:Downloader-BP [Trj]` |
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
| Skyhigh | `Downloader-FCQS!8FEBEA74EFD2` |
| Sophos | `Linux/Dldr-WW` |
| Tamiza | `Backdoor:Linux/VShell.T1` |
| Tencent | `Trojan.Linux.Downloader.cbh` |
| Varist | `E64/Agent.BD.gen!Eldorado` |
| ZoneAlarm | `Linux/Dldr-WW` |
| alibabacloud | `Backdoor:Linux/Vshell.client.A` |
| huorong | `TrojanDownloader/Linux.Agent.bw` |

### [9b69de0c5aea903889bf…](https://bazaar.abuse.ch/sample/9b69de0c5aea903889bf7f50330b6ff9aab3ba93d23a7c4bbcd4f49c0c8e827b/)

- **Familie:** Mirai
- **Erkannt von:** 22 von 73 Engines (30.1%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:Downloader-BR [Drp]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (22/73):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:Downloader-BR [Drp]` |
| Antiy-AVL | `Trojan/Linux.Agent` |
| Avast | `ELF:Downloader-BR [Drp]` |
| Avast-Mobile | `ELF:Downloader-BR [Drp]` |
| Avira | `DR/LINUX.Downloade.BR` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.DownLoader.2961` |
| ESET-NOD32 | `Linux/TrojanDownloader.Agent.IT trojan` |
| Elastic | `Linux.Generic.Threat` |
| F-Secure | `Dropper.DR/LINUX.Downloade.BR` |
| Fortinet | `ELF/Agent.IT!tr` |
| Google | `Detected` |
| Ikarus | `Trojan-Downloader.Linux.Agent` |
| Kaspersky | `HEUR:Trojan.Linux.Agent.pm` |
| Microsoft 🛡️ | `Trojan:Linux/Mirai.AT!MTB` |
| Rising | `Downloader.Agent/Linux!1.14466 (CLASSIC)` |
| SentinelOne | `Static AI - Malicious ELF` |
| Sophos | `Linux/Dldr-WW` |
| Tamiza | `Trojan:Linux/FilelessTcpStager.T3` |
| Tencent | `Trojan.Linux.Downloader.cbh` |
| ZoneAlarm | `Linux/Dldr-WW` |
| huorong | `TrojanDownloader/Linux.Shell.ew` |

### [1c8baeedaada31985e4d…](https://bazaar.abuse.ch/sample/1c8baeedaada31985e4d21709a96e1b28cdf92929a2e3c8837768c2ae4184e34/)

- **Familie:** Snowlight
- **Erkannt von:** 28 von 73 Engines (38.4%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Downloader-FCSM!5E64EA429383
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
| Skyhigh | `Downloader-FCSM!5E64EA429383` |
| Sophos | `Linux/Dldr-WW` |
| Tamiza | `Backdoor:Linux/VShell.T1` |
| Tencent | `Trojan.Linux.Downloader.cbh` |
| TrellixENS | `Downloader-FCSM!5E64EA429383` |
| Varist | `E32/Agent.BE.gen!Eldorado` |
| ZoneAlarm | `Linux/Dldr-WW` |
| alibabacloud | `Backdoor:Linux/Vshell.client.A` |
| huorong | `TrojanDownloader/Linux.Agent.ab!crit` |

### [f2d1ad3aae9c0076a758…](https://bazaar.abuse.ch/sample/f2d1ad3aae9c0076a758af6f77510d06c3e6a67ded29a69b06f41201f506eced/)

- **Familie:** SalatStealer
- **Erkannt von:** 41 von 74 Engines (55.4%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Gen:Variant.Jalapeno.25632
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Gen:Variant.Jalapeno.25632`

**Erkennende Engines (41/74):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Gen:Variant.Jalapeno.25632` |
| APEX | `Malicious` |
| AVG | `Win32:Malware-gen` |
| Antiy-AVL | `Trojan/Win32.Agent` |
| Arcabit | `Trojan.Jalapeno.D6420` |
| Avast | `Win32:Malware-gen` |
| Avira | `TR/W32.Malware` |
| BitDefender 🛡️ | `Gen:Variant.Jalapeno.25632` |
| Bkav | `W32.Malware.A084EE6` |
| CTX | `exe.unknown.jalapeno` |
| CrowdStrike | `win/malicious_confidence_100% (W)` |
| Cylance | `Unsafe` |
| DeepInstinct | `MALICIOUS` |
| DrWeb | `Trojan.Siggen38.27183` |
| ESET-NOD32 | `Generik.LGTOZQH trojan` |
| Elastic | `malicious (high confidence)` |
| Emsisoft | `Gen:Variant.Jalapeno.25632 (B)` |
| F-Secure | `Trojan.TR/W32.Malware` |
| GData | `Gen:Variant.Jalapeno.25632` |
| Google | `Detected` |
| Kaspersky | `UDS:DangerousObject.Multi.Generic` |
| Lionic | `Trojan.Win32.Generic.lvOV` |
| Malwarebytes | `Malware.AI.937038332` |
| MaxSecure | `Trojan.Malware.740518867.susgen` |
| McAfeeD | `ti!F2D1AD3AAE9C` |
| MicroWorld-eScan | `Gen:Variant.Jalapeno.25632` |
| Microsoft 🛡️ | `Trojan:Win32/Wacatac.B!ml` |
| Paloalto | `generic.ml` |
| Rising | `Trojan.Undefined!8.1327C (CLOUD)` |
| Sangfor | `Trojan.Win32.Agent.V1gg` |
| SentinelOne | `Static AI - Malicious PE` |
| Skyhigh | `Artemis` |
| Sophos | `Mal/Generic-S` |
| Symantec | `ML.Attribute.HighConfidence` |
| Trapmine | `malicious.high.ml.score` |
| TrellixENS | `Artemis!9F26FF988CEA` |
| TrendMicro | `TrojanSpy.Win32.SALATSTEALER.YXGLVZ` |
| TrendMicro-HouseCall | `TrojanSpy.Win32.SALATSTEALER.YXGLVZ` |
| VIPRE | `Gen:Variant.Jalapeno.25632` |
| Varist | `W32/ABTrojan.PCSI-8883` |
| alibabacloud | `Trojan:Win/Lazy.Gen` |

### [93ef52eef6e78c673491…](https://bazaar.abuse.ch/sample/93ef52eef6e78c673491e3decdf35a93371a8fdbcfe95815980eef4a64e80440/) ⭐ **WOCHEN-SAMPLE**

- **Familie:** njrat
- **Erkannt von:** 59 von 74 Engines (79.7%)
- **Erkennungsqualität:** ✅ GUT ERKANNT
- **Häufigster Name:** Gen:Heur.MSIL.Krypt.!cdmip!.2
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Gen:Heur.MSIL.Krypt.!cdmip!.2`

**Erkennende Engines (59/74):**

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
| Kingsoft | `MSIL.Trojan-Spy.KeyLogger.gen` |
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

- **elf** (53×)
- **Mirai** (37×)
- **honeypot** (20×)
- **exe** (18×)
- **stealer** (16×)
- **macho** (12×)
- **Torii** (11×)
- **Mach-O** (9×)
- **Snowlight** (9×)
- **AMOS** (8×)
- **cowrie** (7×)
- **ssh** (7×)
- **AtomicStealer** (7×)
- **apk** (6×)
- **jar** (6×)

## Änderungen – 24h-Vergleich

- ↓ **Mirai** -4 (41→37)
- ↓ **unbekannt** -17 (48→31)
- ↑ **Snowlight** +8 (1→9)
- neu: **VShell** (5)
- neu: **ConnectWise** (3)
- neu: **SNOWLIGHT** (3)
- neu: **SilentNet** (3)
- ↑ **njrat** +1 (1→2)
- ↓ **Prometei** -3 (5→2)
- neu: **SalatStealer** (2)

## Änderungen – 7d-Vergleich

- ↑ **Mirai** +4 (33→37)
- ↓ **unbekannt** -14 (45→31)
- neu: **Snowlight** (9)
- neu: **VShell** (5)
- ↑ **ConnectWise** +2 (1→3)
- neu: **SNOWLIGHT** (3)
- neu: **SilentNet** (3)
- ↑ **njrat** +1 (1→2)
- ↓ **Prometei** -4 (6→2)
- neu: **SalatStealer** (2)
- weg: **VisionBot** (war 3)
- weg: **FunStealer** (war 3)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 2.313 MB |
| σ Dateigröße | 4.681 MB |
| Ø Risiko-Score | 66.4/100 |
| Ø Klassifikations-Konfidenz | 69.8% |
| Samples mit VT | 5/101 |
| Samples mit MITRE | 40/101 |
| Eindeutige Familien | 14 |
| Eindeutige Tags | 68 |
| Unbekannte Familien | 5 (5.0%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 04:51 | [70c811bdc998…](https://bazaar.abuse.ch/sample/70c811bdc998122f147339ef314602652b37cc833cfe8e1b4dfd9c3dce9daaf0/) | `apk` | unbekannt | 43.2 | – | – | 🇺🇸US |
| 04:28 | [47f8be2d6069…](https://bazaar.abuse.ch/sample/47f8be2d606929321b64b9b6690e4790aa815e1db11b90ce6239befeed6dcdd8/) | `sh` | unbekannt | 32.2 | – | – | 🇩🇪DE |
| 04:27 | [1f5aea83b9f6…](https://bazaar.abuse.ch/sample/1f5aea83b9f682048582b7f05d4d87e00f549d8890e36714f70c3203f851219a/) | `elf` | Mirai | 84.0 | – | – | 🇩🇪DE |
| 04:27 | [616dd65dc95a…](https://bazaar.abuse.ch/sample/616dd65dc95a4efaec07a2d4126e16f6cdd10b4c014c6ba526f76a0d782cfa1c/) | `elf` | Mirai | 84.0 | – | – | 🇩🇪DE |
| 04:27 | [84153558fc70…](https://bazaar.abuse.ch/sample/84153558fc703c2557538ed09c3760129c10af3393fa99f8af22335f86b5928c/) | `elf` | Mirai | 84.0 | – | – | 🇩🇪DE |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 26.12.2026 05:04 UTC*