# MalwareBazaar – 07.12.2026 03:06 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `8c7f234429d2abf24af3…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **24** |
| Höchster Score | **96.3/100** – e4b97e3082d6df66… |
| Häufigste Familie | **unbekannt** (49x) |
| Häufigster Typ | **elf** (51x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 5 Samples |
| MITRE gemappt | 17 Samples |
| Ø Dateigröße | 2.35 MB (σ=4.93) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 51 | 50.5%  ██████████ |
| `exe` | 37 | 36.6%  ███████ |
| `macho` | 7 | 6.9%  █ |
| `sh` | 3 | 3.0%   |
| `msi` | 3 | 3.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 49 | 48.5% |
| 2 | Snowlight | 18 | 17.8% |
| 3 | Mirai | 12 | 11.9% |
| 4 | VShell | 4 | 4.0% |
| 5 | CoinMiner | 4 | 4.0% |
| 6 | ConnectWise | 3 | 3.0% |
| 7 | SalatStealer | 3 | 3.0% |
| 8 | ELF:Downloader-BR [Drp] | 1 | 1.0% |
| 9 | PythonStealer | 1 | 1.0% |
| 10 | RustyStealer | 1 | 1.0% |
| 11 | Malware | 1 | 1.0% |
| 12 | RemusStealer | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Linux-Malware | 34 | 33.7% | 45% |
| Windows-Malware | 27 | 26.7% | 35% |
| Botnet/IoT | 16 | 15.8% | 90% |
| Andere / Unbekannt | 10 | 9.9% | 20% |
| Infostealer | 6 | 5.9% | 75% |
| Cryptominer | 4 | 4.0% | 75% |
| Loader | 1 | 1.0% | 65% |
| Trojaner | 1 | 1.0% | 65% |
| Ransomware | 1 | 1.0% | 95% |
| RAT | 1 | 1.0% | 95% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 24 | 23.8% |
| 🟠 HOCH | 6 | 5.9% |
| 🟡 MITTEL | 61 | 60.4% |
| 🟢 NIEDRIG | 10 | 9.9% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [e4b97e3082d6df…](https://bazaar.abuse.ch/sample/e4b97e3082d6df66f6bf980a8d3de94ad891053f1b9bdf3fc1add909ebf8e6ea/) | WannaCry | Ransomware | **96.3** | 🔴 KRITISCH | – | – | ? |
| [2b0a9519da402a…](https://bazaar.abuse.ch/sample/2b0a9519da402aa30814982141719887eecddf326bf8675a891e03beabb9ebf5/) | Mirai | Botnet/IoT | **84.3** | 🔴 KRITISCH | – | – | ? |
| [27f2b88da1092c…](https://bazaar.abuse.ch/sample/27f2b88da1092cfe3ec55a9797e5bbd82fd6414702494b8344e5be8170043e55/) | Mirai | Botnet/IoT | **84.3** | 🔴 KRITISCH | – | – | ? |
| [b050ed277ecdc8…](https://bazaar.abuse.ch/sample/b050ed277ecdc892cd9823e1e60760af51e43aaf2608ede4d8b7d90f30841ab4/) | Mirai | Botnet/IoT | **84.1** | 🔴 KRITISCH | – | – | ? |
| [72ea5753ed7c66…](https://bazaar.abuse.ch/sample/72ea5753ed7c6696473a9473f835e67f490b3b333f8db768dc685c3377356887/) | Mirai | Botnet/IoT | **83.9** | 🔴 KRITISCH | – | – | ? |
| [126a09df4a51b3…](https://bazaar.abuse.ch/sample/126a09df4a51b3947aa125ba18e1a90711cb4cda5d1cb963d9e034afc1fb0eff/) | Mirai | Botnet/IoT | **83.9** | 🔴 KRITISCH | – | – | ? |
| [6ae2a588120dd8…](https://bazaar.abuse.ch/sample/6ae2a588120dd8d872c76768d8b1d3e57b7208cd4b72e03009ed5a17ca6dbdd8/) | Mirai | Botnet/IoT | **83.9** | 🔴 KRITISCH | – | – | ? |
| [53a3da104cbd4a…](https://bazaar.abuse.ch/sample/53a3da104cbd4aa8d4a60a9460011b9f4a0ce7af4d4d8ba5ff19cf428cb7db1e/) | Mirai | Botnet/IoT | **83.9** | 🔴 KRITISCH | – | – | ? |
| [5cc2aa642d743d…](https://bazaar.abuse.ch/sample/5cc2aa642d743da96f077d38528884b37f9bcbff9b5577f28d1bc9901012d2a8/) | Mirai | Botnet/IoT | **83.8** | 🔴 KRITISCH | – | – | ? |
| [d6e3589c323101…](https://bazaar.abuse.ch/sample/d6e3589c323101f86fc574f83318deafeede57a6e2ca5584747a0507a6c2e958/) | Mirai | Botnet/IoT | **83.7** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.1% Erkennungsrate (6705/8265 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.1% | 6705/8265 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.5% | 6403/8265 |
| 6 | Kaspersky | 75.4% | 6227/8264 |
| 7 | Ad-Aware | 75.0% | 3/4 |
| 8 | Google | 71.3% | 5889/8261 |
| 9 | Rising | 68.7% | 5674/8265 |
| 10 | Varist | 66.1% | 5463/8260 |
| 11 | Tencent | 65.3% | 5250/8039 |
| 12 | Avast | 64.9% | 5362/8261 |
| 13 | AVG | 64.9% | 5362/8260 |
| 14 | huorong | 61.2% | 5049/8256 |
| 15 | McAfeeD | 61.2% | 5055/8257 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 58 | 57.4% |
| 🪟 Windows | 36 | 35.6% |
| 🍎 macOS | 7 | 6.9% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 97 | 96.0% |
| Trojanisierte Software | 3 | 3.0% |
| Exploit / N-Day | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇺🇸 US | 71 | 70.3% |
| 2 | 🇩🇪 DE | 15 | 14.9% |
| 3 | 🇫🇷 FR | 12 | 11.9% |
| 4 | 🇳🇱 NL | 2 | 2.0% |
| 5 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 17 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 16 |
| Lateral Movement | 16 |
| Command and Control | 1 |
| Collection | 1 |

<details><summary>2b0a9519da402aa30814… – Mirai | 🔴 KRITISCH 84.3/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>27f2b88da1092cfe3ec5… – Mirai | 🔴 KRITISCH 84.3/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>b050ed277ecdc892cd98… – Mirai | 🔴 KRITISCH 84.1/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>72ea5753ed7c6696473a… – Mirai | 🔴 KRITISCH 83.9/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [87ff91254957ccd65d2c…](https://bazaar.abuse.ch/sample/87ff91254957ccd65d2ca6c93f9ce31705f3f7f833ebf4ac3b0aee9c7719278d/)

- **Familie:** Mirai
- **Erkannt von:** 21 von 73 Engines (28.8%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:Downloader-BR [Drp]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (21/73):**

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
| Tencent | `Trojan.Linux.Downloader.cbh` |
| ZoneAlarm | `Linux/Dldr-WW` |
| huorong | `TrojanDownloader/Linux.Shell.ew` |

### [30481f9a40d750303b97…](https://bazaar.abuse.ch/sample/30481f9a40d750303b97d812a979e40275f9e76eb003a6be214ede7bcced0bf2/)

- **Familie:** Mirai
- **Erkannt von:** 37 von 73 Engines (50.7%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Gen:Variant.Linux.Mirai.33
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Gen:Variant.Linux.Mirai.33`

**Erkennende Engines (37/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Gen:Variant.Linux.Mirai.33` |
| AVG | `ELF:Hajime-R [Trj]` |
| AhnLab-V3 | `Linux/Mirai.Gen` |
| Antiy-AVL | `Trojan[Backdoor]/Linux.Mirai.b` |
| Arcabit | `Trojan.Linux.Mirai.33` |
| Avast | `ELF:Hajime-R [Trj]` |
| Avast-Mobile | `ELF:Mirai-DN [Trj]` |
| Avira | `EXP/ELF.Mirai.L` |
| BitDefender 🛡️ | `Gen:Variant.Linux.Mirai.33` |
| CTX | `elf.unknown.mirai` |
| ClamAV | `Unix.Trojan.Mirai-7100807-0` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.Mirai.10589` |
| ESET-NOD32 | `Linux/Mirai.A trojan` |
| Elastic | `Linux.Trojan.Mirai` |
| Emsisoft | `Gen:Variant.Linux.Mirai.33 (B)` |
| F-Secure | `Exploit.EXP/ELF.Mirai.L` |
| Fortinet | `ELF/Mirai.A!tr` |
| GData | `Linux.Trojan.Mirai.B` |
| Google | `Detected` |
| Ikarus | `Linux.AVI.Bot` |
| Kaspersky | `HEUR:Backdoor.Linux.Mirai.fg` |
| MicroWorld-eScan | `Gen:Variant.Linux.Mirai.33` |
| Microsoft 🛡️ | `Backdoor:Linux/Gafgyt.W!MTB` |
| Rising | `Backdoor.Mirai/Linux!1.B311 (CLASSIC)` |
| Sangfor | `Suspicious.Linux.Save.a` |
| SentinelOne | `Static AI - Malicious ELF` |
| Sophos | `Linux/DDoS-CI` |
| Symantec | `Linux.Mirai` |
| Tencent | `Trojan.Linux.Mirai.agh` |
| TrendMicro | `Possible_MIRAI.SMLBD1` |
| TrendMicro-HouseCall | `Possible_MIRAI.SMLBD1` |
| VBA32 | `Trojan.Linux.Mirai.L48.8c1182` |
| VIPRE | `Gen:Variant.Linux.Mirai.33` |
| Varist | `E32/Mirai.EK.gen!Camelot` |
| ZoneAlarm | `Linux/DDoS-CI` |
| huorong | `Trojan/Linux.Mirai.f` |

### [e18a740d810fc8699019…](https://bazaar.abuse.ch/sample/e18a740d810fc8699019edfecef54c0339895396269bc0b4655602677888fcfe/)

- **Familie:** ELF:Downloader-BR [Drp]
- **Erkannt von:** 21 von 73 Engines (28.8%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:Downloader-BR [Drp]
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (21/73):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:Downloader-BR [Drp]` |
| Antiy-AVL | `Trojan/Linux.Multiverze` |
| Avast | `ELF:Downloader-BR [Drp]` |
| Avast-Mobile | `ELF:Downloader-BR [Drp]` |
| Avira | `DR/LINUX.Downloade.BR` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.DownLoader.2312` |
| ESET-NOD32 | `Linux/TrojanDownloader.Agent.IT trojan` |
| Elastic | `Linux.Generic.Threat` |
| F-Secure | `Dropper.DR/LINUX.Downloade.BR` |
| Fortinet | `ELF/Agent.IT!tr` |
| Google | `Detected` |
| Ikarus | `Trojan-Downloader.Linux.Agent` |
| Kaspersky | `HEUR:Trojan.Linux.Agent.pm` |
| Microsoft 🛡️ | `Trojan:Linux/SAgnt.AI!MTB` |
| Rising | `Downloader.Agent/Linux!8.13C9D (TFE:14:7f7dlmYAy1C)` |
| SentinelOne | `Static AI - Malicious ELF` |
| Tencent | `Trojan.Linux.Downloader.cbh` |
| Varist | `E32/Agent.DB.gen!Eldorado` |
| alibabacloud | `Trojan[downloader]:Linux/Agent.7a308702` |
| huorong | `TrojanDownloader/Linux.Agent.bw` |

### [97820685146f5185e912…](https://bazaar.abuse.ch/sample/97820685146f5185e9121a775de8093ad278f8784e769fc0ac2890538f87116c/)

- **Familie:** Malware
- **Erkannt von:** 25 von 73 Engines (34.2%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** W32.Malware.EE64F565
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (25/73):**

| Engine | Erkannter Name |
|--------|----------------|
| Antiy-AVL | `Trojan[Packed]/Win64.VMProtect` |
| Bkav | `W32.Malware.EE64F565` |
| CrowdStrike | `win/malicious_confidence_100% (W)` |
| Cylance | `Unsafe` |
| DeepInstinct | `MALICIOUS` |
| ESET-NOD32 | `Win64/Packed.VMProtect.AC suspicious application` |
| Elastic | `malicious (high confidence)` |
| Fortinet | `Riskware/Application` |
| Google | `Detected` |
| Gridinsoft | `Trojan.Heur!.03210023` |
| Ikarus | `Trojan.Win32.Wacatac` |
| Lionic | `Trojan.Win32.Generic.4!c` |
| Malwarebytes | `Malware.Heuristic.2025` |
| MaxSecure | `Trojan.Malware.698973404.susgen` |
| McAfeeD | `ti!97820685146F` |
| Microsoft 🛡️ | `Trojan:Win32/Wacatac.B!ml` |
| Paloalto | `generic.ml` |
| Sangfor | `Trojan.Win32.Agent.Vd8x` |
| SentinelOne | `Static AI - Malicious PE` |
| Skyhigh | `Artemis` |
| Symantec | `ML.Attribute.HighConfidence` |
| Trapmine | `malicious.moderate.ml.score` |
| TrellixENS | `Artemis!90083F61E100` |
| Varist | `W64/ABApplication.CFAK-5883` |
| alibabacloud | `VirTool:Win/Wacatac.B9nj` |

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

- **elf** (51×)
- **exe** (36×)
- **Snowlight** (18×)
- **Mirai** (16×)
- **rozena** (8×)
- **honeypot** (7×)
- **macho** (7×)
- **AMOS** (6×)
- **ClickFix** (6×)
- **Foxveil** (6×)
- **Mach-O** (6×)
- **macOS** (6×)
- **Torii** (5×)
- **VShell** (4×)
- **CoinMiner** (4×)

## Änderungen – 24h-Vergleich

- ↑ **unbekannt** +3 (46→49)
- neu: **Snowlight** (18)
- ↑ **Mirai** +10 (2→12)
- ↓ **VShell** -16 (20→4)
- ↓ **CoinMiner** -7 (11→4)
- neu: **ConnectWise** (3)
- ↑ **SalatStealer** +2 (1→3)
- neu: **ELF:Downloader-BR [Drp]** (1)
- neu: **PythonStealer** (1)
- ↓ **RustyStealer** -1 (2→1)
- weg: **Hajime** (war 2)
- weg: **WARDENStealer** (war 2)
- weg: **RemcosRAT** (war 2)

## Änderungen – 7d-Vergleich

- ↓ **unbekannt** -5 (54→49)
- ↑ **Snowlight** +17 (1→18)
- ↓ **Mirai** -5 (17→12)
- ↓ **VShell** -3 (7→4)
- ↑ **CoinMiner** +1 (3→4)
- neu: **ConnectWise** (3)
- ↑ **SalatStealer** +1 (2→3)
- neu: **ELF:Downloader-BR [Drp]** (1)
- neu: **PythonStealer** (1)
- neu: **RustyStealer** (1)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 2.355 MB |
| σ Dateigröße | 4.930 MB |
| Ø Risiko-Score | 51.1/100 |
| Ø Klassifikations-Konfidenz | 51.3% |
| Samples mit VT | 5/101 |
| Samples mit MITRE | 17/101 |
| Eindeutige Familien | 15 |
| Eindeutige Tags | 34 |
| Unbekannte Familien | 10 (9.9%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 03:01 | [056067aabb05…](https://bazaar.abuse.ch/sample/056067aabb0540a75af05e24feacc492421e9d9b96a5fa67839670afadc05948/) | `elf` | unbekannt | 43.3 | – | – | 🇺🇸US |
| 03:00 | [ef0155431355…](https://bazaar.abuse.ch/sample/ef0155431355c39f013f61581f55f0c5793262ff4a8e7b4a1e18690074338c6f/) | `elf` | unbekannt | 43.3 | – | – | 🇺🇸US |
| 02:58 | [b7ba6d5232da…](https://bazaar.abuse.ch/sample/b7ba6d5232dacec69c59e4901b39ed48fa46fe360782769d993f820829dcdde9/) | `sh` | unbekannt | 32.6 | – | – | 🇺🇸US |
| 02:51 | [72609fc3c296…](https://bazaar.abuse.ch/sample/72609fc3c2963d42ddc24fac9070608892c063eed3f5e4135ba856d3458669d3/) | `exe` | unbekannt | 38.9 | – | – | 🇺🇸US |
| 02:51 | [8909e2e6c72b…](https://bazaar.abuse.ch/sample/8909e2e6c72b21c11531932cec2173fbae9004bb018f82fc6557f3b589e5db97/) | `elf` | Snowlight | 43.1 | – | – | 🇺🇸US |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 07.12.2026 03:06 UTC*