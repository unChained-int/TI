# MalwareBazaar – 06.12.2026 03:03 UTC

Dieser Run hat **98 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `8c7f234429d2abf24af3…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **99** |
| Kritisch (≥75) | **20** |
| Höchster Score | **89.4/100** – cd4e90d6eabad72f… |
| Häufigste Familie | **unbekannt** (54x) |
| Häufigster Typ | **elf** (32x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 4 Samples |
| MITRE gemappt | 13 Samples |
| Ø Dateigröße | 2.08 MB (σ=5.07) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 32 | 32.3%  ██████ |
| `exe` | 21 | 21.2%  ████ |
| `macho` | 15 | 15.2%  ███ |
| `ps1` | 9 | 9.1%  █ |
| `sh` | 8 | 8.1%  █ |
| `bat` | 6 | 6.1%  █ |
| `zip` | 5 | 5.1%  █ |
| `apk` | 1 | 1.0%   |
| `jar` | 1 | 1.0%   |
| `lnk` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 54 | 54.5% |
| 2 | Snowlight | 11 | 11.1% |
| 3 | Prometei | 8 | 8.1% |
| 4 | SNOWLIGHT | 7 | 7.1% |
| 5 | njrat | 7 | 7.1% |
| 6 | Mirai | 5 | 5.1% |
| 7 | RemoteTool ( 006dba651 ) | 1 | 1.0% |
| 8 | Adware.OfferCore | 1 | 1.0% |
| 9 | ConnectWise | 1 | 1.0% |
| 10 | SalatStealer | 1 | 1.0% |
| 11 | RemusStealer | 1 | 1.0% |
| 12 | Malware | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Linux-Malware | 25 | 25.3% | 45% |
| Andere / Unbekannt | 24 | 24.2% | 20% |
| Skript/Dropper | 15 | 15.2% | 35% |
| Windows-Malware | 9 | 9.1% | 35% |
| RAT | 7 | 7.1% | 95% |
| Botnet/IoT | 6 | 6.1% | 92% |
| Backdoor | 4 | 4.0% | 72% |
| Loader | 3 | 3.0% | 75% |
| Infostealer | 3 | 3.0% | 75% |
| Trojaner | 2 | 2.0% | 65% |
| Android-Malware | 1 | 1.0% | 45% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 20 | 20.2% |
| 🟠 HOCH | 5 | 5.1% |
| 🟡 MITTEL | 50 | 50.5% |
| 🟢 NIEDRIG | 24 | 24.2% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [cd4e90d6eabad7…](https://bazaar.abuse.ch/sample/cd4e90d6eabad72fee0551095033acd4568204f3ae1f09e1688a53613e0bd9d4/) | njrat | RAT | **89.4** | 🔴 KRITISCH | – | – | ? |
| [9d0db09db73a7a…](https://bazaar.abuse.ch/sample/9d0db09db73a7a773e21354dd8cce577ae9e038f1d8ccdb4b4783b5bf0c1cfe1/) | njrat | RAT | **89.4** | 🔴 KRITISCH | – | – | ? |
| [ffc4df632e5f5d…](https://bazaar.abuse.ch/sample/ffc4df632e5f5dc7c2bcf440944dbba331d7fbab3a721b352515a52047421efd/) | njrat | RAT | **87.7** | 🔴 KRITISCH | – | – | ? |
| [a291aad6f8a8b9…](https://bazaar.abuse.ch/sample/a291aad6f8a8b9a4e63fde240a10161769c1fa5c104aec47b9cd4549411998cc/) | njrat | RAT | **87.3** | 🔴 KRITISCH | – | – | ? |
| [df8e6887fe60f8…](https://bazaar.abuse.ch/sample/df8e6887fe60f8e6df5714376c3ab33c6438e0fedef3eb46e391e9ea29ef0688/) | njrat | RAT | **87.1** | 🔴 KRITISCH | – | – | ? |
| [be4169d7b1b831…](https://bazaar.abuse.ch/sample/be4169d7b1b831cca1e3720af655cb0ac6d1cd5e6297df6120a0ccb83e532155/) | njrat | RAT | **87.0** | 🔴 KRITISCH | – | – | ? |
| [685df0ab4c5d79…](https://bazaar.abuse.ch/sample/685df0ab4c5d79ddbaa50ae5cb9ec973d82eb099a256261ae2d29189b7a6cf84/) | Mirai | Botnet/IoT | **83.9** | 🔴 KRITISCH | – | – | ? |
| [598c1422eaba7d…](https://bazaar.abuse.ch/sample/598c1422eaba7dd874de68dee639128c9c9163b9e2efb1173dad260a3f8a53ee/) | Mirai | Botnet/IoT | **83.8** | 🔴 KRITISCH | – | – | ? |
| [0f8ac86a518ba0…](https://bazaar.abuse.ch/sample/0f8ac86a518ba0f458ca4fd036bd3538cb8e02bcc67c7c9ee7556c2a2296d096/) | Mirai | Botnet/IoT | **83.8** | 🔴 KRITISCH | – | – | ? |
| [2e87c15a6ab97d…](https://bazaar.abuse.ch/sample/2e87c15a6ab97d55f6649de239201d1d087035d1f5292aac366f7a435dd377ea/) | Mirai | Botnet/IoT | **82.7** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.1% Erkennungsrate (6695/8251 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.0% | 23/25 |
| 2 | Microsoft 🛡️ | 81.1% | 6695/8251 |
| 3 | McAfee-GW-Edition | 80.0% | 4/5 |
| 4 | MAX | 80.0% | 8/10 |
| 5 | ESET-NOD32 | 77.5% | 6393/8251 |
| 6 | Kaspersky | 75.4% | 6219/8250 |
| 7 | Ad-Aware | 75.0% | 3/4 |
| 8 | Google | 71.3% | 5878/8247 |
| 9 | Rising | 68.7% | 5665/8251 |
| 10 | Varist | 66.2% | 5455/8246 |
| 11 | Tencent | 65.3% | 5242/8025 |
| 12 | Avast | 64.9% | 5355/8247 |
| 13 | AVG | 64.9% | 5355/8246 |
| 14 | huorong | 61.2% | 5041/8243 |
| 15 | McAfeeD | 61.2% | 5048/8243 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 40 | 40.4% |
| 🪟 Windows | 37 | 37.4% |
| 🍎 macOS | 15 | 15.2% |
| 📦 Archiv | 5 | 5.1% |
| 🤖 Android | 1 | 1.0% |
| ❓ Unbekannt | 1 | 1.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 96 | 97.0% |
| MaaS-Loader | 2 | 2.0% |
| APK-Sideloading | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇺🇸 US | 60 | 60.6% |
| 2 | 🇩🇪 DE | 13 | 13.1% |
| 3 | 🇫🇷 FR | 10 | 10.1% |
| 4 | 🇳🇱 NL | 7 | 7.1% |
| 5 | 🇭🇺 HU | 5 | 5.1% |
| 6 | 🇸🇬 SG | 2 | 2.0% |
| 7 | 🇯🇵 JP | 1 | 1.0% |
| 8 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 13 von 99 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Command and Control | 7 |
| Collection | 7 |
| Initial Access | 6 |
| Lateral Movement | 6 |

<details><summary>cd4e90d6eabad72fee05… – njrat | 🔴 KRITISCH 89.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>9d0db09db73a7a773e21… – njrat | 🔴 KRITISCH 89.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>ffc4df632e5f5dc7c2bc… – njrat | 🔴 KRITISCH 87.7/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>a291aad6f8a8b9a4e63f… – njrat | 🔴 KRITISCH 87.3/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>df8e6887fe60f8e6df57… – njrat | 🔴 KRITISCH 87.1/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [0e275dfad6bc1eb9e71e…](https://bazaar.abuse.ch/sample/0e275dfad6bc1eb9e71e954cd2f00b2a497dddcfe122ee5b250daadeae93bf8d/)

- **Familie:** RemoteTool ( 006dba651 )
- **Erkannt von:** 14 von 73 Engines (19.2%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** RemoteTool ( 006dba651 )
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (14/73):**

| Engine | Erkannter Name |
|--------|----------------|
| CrowdStrike | `win/malicious_confidence_100% (W)` |
| DeepInstinct | `MALICIOUS` |
| DrWeb | `Adware.Covus.105` |
| ESET-NOD32 | `MSIL/RemoteAdmin.Datto.A potentially unsafe application` |
| Fortinet | `Adware/RemoteAdmin_Datto` |
| K7AntiVirus | `RemoteTool ( 006dba651 )` |
| K7GW | `RemoteTool ( 006dba651 )` |
| Kaspersky | `not-a-virus:HEUR:RemoteAdmin.Win32.Datto.gen` |
| Rising | `Hacktool.Datto!8.1D9CC (LESS:bWQ1OsOrA6rrKHCW)` |
| Sophos | `Generic Reputation PUA (PUA)` |
| TrellixENS | `Artemis!65D1A1CF975E` |
| VBA32 | `SigCompromised.DattoLLC` |
| Varist | `W32/RMMAgent.A.gen!Eldorado` |
| alibabacloud | `Backdoor[rat]:MSIL/RemoteAdmin.Ddlfh` |

### [183067f780803a533489…](https://bazaar.abuse.ch/sample/183067f780803a533489b5c8c03f5865cc0346d3c399101dc85ea0d8eba95f20/)

- **Familie:** Snowlight
- **Erkannt von:** 34 von 73 Engines (46.6%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Backdoor.Linux.VSHELL.YXGLEZ
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (34/73):**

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
| DrWeb | `Linux.DownLoader.2270` |
| ESET-NOD32 | `Linux/TrojanDownloader.Agent.IT trojan` |
| Elastic | `Linux.Generic.Threat` |
| F-Secure | `Trojan.TR/LINUX.Downloade.BP` |
| Fortinet | `ELF/Agent.IT!tr` |
| GData | `Linux.Trojan.Agent.FE2I7V` |
| Google | `Detected` |
| Ikarus | `Trojan-Downloader.Linux.Agent` |
| Jiangmin | `Trojan.Linux.emw` |
| Kaspersky | `HEUR:Trojan.Linux.Agent.pm` |
| Lionic | `Trojan.Linux.VShell.4!c` |
| McAfeeD | `ti!183067F78080` |
| Microsoft 🛡️ | `Trojan:Linux/Mirai.AT!MTB` |
| Rising | `Backdoor.VShell/Linux!1.1312B (CLASSIC)` |
| SentinelOne | `Static AI - Malicious ELF` |
| Skyhigh | `Downloader-FCQS!278B43076429` |
| Sophos | `Linux/Dldr-WW` |
| Symantec | `Worm.Mirai!ATN` |
| Tencent | `Trojan.Linux.Downloader.cbh` |
| TrendMicro | `Backdoor.Linux.VSHELL.YXGLEZ` |
| TrendMicro-HouseCall | `Backdoor.Linux.VSHELL.YXGLEZ` |
| VBA32 | `Trojan.Elf64.Agent` |
| Varist | `E64/ABApplication.NQ` |
| ZoneAlarm | `Linux/Dldr-WW` |
| alibabacloud | `Backdoor:Linux/Vshell.client.A` |
| huorong | `TrojanDownloader/Linux.Shell.ew` |

### [7439669e73b1c7af8433…](https://bazaar.abuse.ch/sample/7439669e73b1c7af84334fddfb9fdc50004ae008d6a70b018469931b63e68884/)

- **Familie:** Malware
- **Erkannt von:** 8 von 73 Engines (11.0%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** W32.Malware.7C923C72
- **VT-Reputation:** -49
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (8/73):**

| Engine | Erkannter Name |
|--------|----------------|
| Bkav | `W32.Malware.7C923C72` |
| Elastic | `malicious (high confidence)` |
| Ikarus | `Win32.Outbreak` |
| Kaspersky | `HEUR:Trojan.Win32.Btcon.a` |
| Paloalto | `generic.ml` |
| Sangfor | `Trojan.Win32.Save.a` |
| Sophos | `Mal/Generic-S` |
| Trapmine | `suspicious.low.ml.score` |

### [8c7f234429d2abf24af3…](https://bazaar.abuse.ch/sample/8c7f234429d2abf24af3dc8f3eba810ac07596d04f93e040e6c4a7c031a76f69/) ⭐ **WOCHEN-SAMPLE**

- **Familie:** njrat
- **Erkannt von:** 54 von 73 Engines (74.0%)
- **Erkennungsqualität:** ✅ GUT ERKANNT
- **Häufigster Name:** Gen:Heur.MSIL.Krypt.!cdmip!.2
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Gen:Heur.MSIL.Krypt.!cdmip!.2`

**Erkennende Engines (54/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Spyware.GenericAD.Agent` |
| APEX | `Malicious` |
| AhnLab-V3 | `Malware/Gen.RL_Reputation.C4341029` |
| Antiy-AVL | `Trojan/MSIL.Bladabindi` |
| Arcabit | `Trojan.MSIL.Krypt.!cdmip!.2` |
| Avira | `TR/Dropper.Gen` |
| BitDefender 🛡️ | `Gen:Heur.MSIL.Krypt.!cdmip!.2` |
| Bkav | `W32.Malware.596430E` |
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
| Sophos | `Troj/MSIL-TMU` |
| Symantec | `Backdoor.Ratenjay!gen3` |
| Tencent | `Trojan.Msil.Bladabindi.16009413` |
| Trapmine | `malicious.moderate.ml.score` |
| TrendMicro-HouseCall | `Trojan.Win32.VSX.PE04CAR` |
| VBA32 | `Trojan.MSIL.Bladabindi.Heur` |
| VIPRE | `Gen:Heur.MSIL.Krypt.!cdmip!.2` |
| Varist | `W32/Bladabindi.HK.gen!Eldorado` |
| ViRobot | `Trojan.Win.Z.Bladabindi.21504.WX` |
| VirIT | `Trojan.Win32.MSIL_Heur.A` |
| Webroot | `W32.Malware.gen` |
| ZoneAlarm | `Troj/MSIL-TMU` |
| alibabacloud | `Trojan:MSIL/Bladabindi.HTZ2XJC` |
| huorong | `Trojan/MSIL.Agent.q` |


## Top Tags

- **elf** (31×)
- **opendir** (21×)
- **exe** (20×)
- **hacktool** (20×)
- **macho** (15×)
- **lateral-movement** (12×)
- **password-spray** (12×)
- **Snowlight** (11×)
- **ps1** (9×)
- **Prometei** (8×)
- **SNOWLIGHT** (7×)
- **sh** (7×)
- **njrat** (6×)
- **RAT** (6×)
- **Mirai** (6×)

## Änderungen – 24h-Vergleich

- ↓ **unbekannt** -6 (60→54)
- ↑ **Snowlight** +9 (2→11)
- ↑ **Prometei** +2 (6→8)
- neu: **SNOWLIGHT** (7)
- ↑ **njrat** +6 (1→7)
- ↓ **Mirai** -13 (18→5)
- neu: **RemoteTool ( 006dba651 )** (1)
- neu: **Adware.OfferCore** (1)
- neu: **ConnectWise** (1)
- neu: **SalatStealer** (1)
- weg: **CoinMiner** (war 4)

## Änderungen – 7d-Vergleich

- ↑ **unbekannt** +5 (49→54)
- ↑ **Snowlight** +10 (1→11)
- ↑ **Prometei** +1 (7→8)
- neu: **SNOWLIGHT** (7)
- ↑ **njrat** +6 (1→7)
- ↓ **Mirai** -16 (21→5)
- neu: **RemoteTool ( 006dba651 )** (1)
- neu: **Adware.OfferCore** (1)
- neu: **ConnectWise** (1)
- ↓ **SalatStealer** -1 (2→1)
- weg: **VShell** (war 4)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 2.084 MB |
| σ Dateigröße | 5.068 MB |
| Ø Risiko-Score | 48.0/100 |
| Ø Klassifikations-Konfidenz | 46.2% |
| Samples mit VT | 4/99 |
| Samples mit MITRE | 13/99 |
| Eindeutige Familien | 13 |
| Eindeutige Tags | 64 |
| Unbekannte Familien | 24 (24.2%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 02:52 | [2e8dffd424d1…](https://bazaar.abuse.ch/sample/2e8dffd424d10b14490e8d0cbe49681d0624ad9b5959bfb7a270ac9a0fdeae1d/) | `sh` | unbekannt | 32.6 | – | – | 🇺🇸US |
| 02:41 | [98c30d4c80a3…](https://bazaar.abuse.ch/sample/98c30d4c80a3bd8898d422e72cf690a1455dd580ba8f504d6c9be0739556f6cd/) | `elf` | unbekannt | 43.0 | – | – | 🇺🇸US |
| 02:41 | [692dcd60ab59…](https://bazaar.abuse.ch/sample/692dcd60ab59d7d499fa86b8836ba68bf9c35f04a0b61f4bb25e09057b78da5a/) | `elf` | unbekannt | 43.0 | – | – | 🇺🇸US |
| 02:40 | [620cc69c4e9a…](https://bazaar.abuse.ch/sample/620cc69c4e9ae62eac93c793ef633fdd5782a9fe9cd48e57c57dc45902d4e78f/) | `elf` | Snowlight | 43.0 | – | – | 🇺🇸US |
| 02:40 | [30141fbec808…](https://bazaar.abuse.ch/sample/30141fbec808b3c3b61a017a49399c574f2aed65802a9ac4df7a57af483884c4/) | `macho` | SNOWLIGHT | 32.4 | – | – | 🇺🇸US |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 06.12.2026 03:03 UTC*