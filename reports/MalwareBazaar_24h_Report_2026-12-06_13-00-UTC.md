# MalwareBazaar – 06.12.2026 13:00 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `8c7f234429d2abf24af3…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **11** |
| Höchster Score | **84.4/100** – f0b8d6b8f93151fe… |
| Häufigste Familie | **VShell** (41x) |
| Häufigster Typ | **elf** (50x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 5 Samples |
| MITRE gemappt | 5 Samples |
| Ø Dateigröße | 3.50 MB (σ=3.15) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 50 | 49.5%  █████████ |
| `exe` | 35 | 34.7%  ██████ |
| `macho` | 7 | 6.9%  █ |
| `sh` | 4 | 4.0%   |
| `jar` | 3 | 3.0%   |
| `gz` | 2 | 2.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | VShell | 41 | 40.6% |
| 2 | unbekannt | 31 | 30.7% |
| 3 | CoinMiner | 11 | 10.9% |
| 4 | Prometei | 5 | 5.0% |
| 5 | Hajime | 4 | 4.0% |
| 6 | Mirai | 4 | 4.0% |
| 7 | XorDDoS | 2 | 2.0% |
| 8 | RemusStealer | 1 | 1.0% |
| 9 | MopsStealer | 1 | 1.0% |
| 10 | njrat | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Linux-Malware | 44 | 43.6% | 45% |
| Windows-Malware | 20 | 19.8% | 35% |
| Andere / Unbekannt | 13 | 12.9% | 20% |
| Cryptominer | 11 | 10.9% | 75% |
| Botnet/IoT | 6 | 5.9% | 88% |
| Infostealer | 5 | 5.0% | 75% |
| Trojaner | 1 | 1.0% | 65% |
| RAT | 1 | 1.0% | 95% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 11 | 10.9% |
| 🟠 HOCH | 13 | 12.9% |
| 🟡 MITTEL | 64 | 63.4% |
| 🟢 NIEDRIG | 13 | 12.9% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [f0b8d6b8f93151…](https://bazaar.abuse.ch/sample/f0b8d6b8f93151fe84287083652d17241748e01f0797b6addddb11d392dd912a/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [a3c4abed015d32…](https://bazaar.abuse.ch/sample/a3c4abed015d3214bad58d695b544c907e1581b5b5aca03a40e709dea162113e/) | Mirai | Botnet/IoT | **83.9** | 🔴 KRITISCH | – | – | ? |
| [8b01d383295e46…](https://bazaar.abuse.ch/sample/8b01d383295e46d18058c2e26a34e5402756c8c2e6f47358bde154016e257c9b/) | Mirai | Botnet/IoT | **83.9** | 🔴 KRITISCH | – | – | ? |
| [6218af81669868…](https://bazaar.abuse.ch/sample/6218af816698689f1fe43a9ba0b4d3aa260b86a187d8c91487285c1f276d6fb0/) | Mirai | Botnet/IoT | **82.2** | 🔴 KRITISCH | 24.7% | 🟡 SCHWACH ERKANNT | ✗ |
| [87594d06cd82e3…](https://bazaar.abuse.ch/sample/87594d06cd82e30362186e0c3bf46327151e6a174930aa50acf7d980d8b1fbfd/) | RemusStealer | Infostealer | **81.3** | 🔴 KRITISCH | – | – | ? |
| [bd4552b52684ef…](https://bazaar.abuse.ch/sample/bd4552b52684ef6652715c48f1d4960ed0bfb96e0c93e36f3d70869f6a93cde9/) | MopsStealer | Infostealer | **81.3** | 🔴 KRITISCH | – | – | ? |
| [293a0524333a98…](https://bazaar.abuse.ch/sample/293a0524333a98b3c312e63c37f3d9407769316cf116a1fbcc6132e88937bcfb/) | unbekannt | Infostealer | **81.3** | 🔴 KRITISCH | – | – | ? |
| [3a75b306922198…](https://bazaar.abuse.ch/sample/3a75b306922198e7cb260496ffd7d162cb9c5181c595e23893a3e3ff781d4d67/) | unbekannt | Infostealer | **81.3** | 🔴 KRITISCH | – | – | ? |
| [9b5f1bfbb2a833…](https://bazaar.abuse.ch/sample/9b5f1bfbb2a833001bbeb8da001473eaafe24f63b7a66666266eba53c4ad9065/) | unbekannt | Infostealer | **81.3** | 🔴 KRITISCH | – | – | ? |
| [8cf4a7f109384c…](https://bazaar.abuse.ch/sample/8cf4a7f109384c53aa1f9bdf1a118cdbfd1d23b870acae40325fbe55d0ab3fcc/) | XorDDoS | Botnet/IoT | **75.3** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.1% Erkennungsrate (6699/8256 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.1% | 6699/8256 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.5% | 6397/8256 |
| 6 | Kaspersky | 75.4% | 6222/8255 |
| 7 | Ad-Aware | 75.0% | 3/4 |
| 8 | Google | 71.3% | 5883/8252 |
| 9 | Rising | 68.7% | 5669/8256 |
| 10 | Varist | 66.1% | 5458/8251 |
| 11 | Tencent | 65.3% | 5245/8030 |
| 12 | Avast | 64.9% | 5359/8252 |
| 13 | AVG | 64.9% | 5359/8251 |
| 14 | McAfeeD | 61.3% | 5052/8248 |
| 15 | huorong | 61.2% | 5044/8247 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 79 | 78.2% |
| 🪟 Windows | 17 | 16.8% |
| ❓ Unbekannt | 3 | 3.0% |
| 📦 Archiv | 2 | 2.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 100 | 99.0% |
| MaaS-Loader | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🌐 UZ | 44 | 43.6% |
| 2 | 🇩🇪 DE | 41 | 40.6% |
| 3 | 🇺🇸 US | 11 | 10.9% |
| 4 | 🇫🇷 FR | 3 | 3.0% |
| 5 | 🇳🇱 NL | 1 | 1.0% |
| 6 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 5 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 4 |
| Lateral Movement | 4 |
| Command and Control | 1 |
| Collection | 1 |

<details><summary>f0b8d6b8f93151fe8428… – Mirai | 🔴 KRITISCH 84.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>a3c4abed015d3214bad5… – Mirai | 🔴 KRITISCH 83.9/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>8b01d383295e46d18058… – Mirai | 🔴 KRITISCH 83.9/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>6218af816698689f1fe4… – Mirai | 🔴 KRITISCH 82.2/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [6218af816698689f1fe4…](https://bazaar.abuse.ch/sample/6218af816698689f1fe43a9ba0b4d3aa260b86a187d8c91487285c1f276d6fb0/)

- **Familie:** Mirai
- **Erkannt von:** 18 von 73 Engines (24.7%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:Agent-AYQ [Trj]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (18/73):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:Agent-AYQ [Trj]` |
| Avast | `ELF:Agent-AYQ [Trj]` |
| Avast-Mobile | `ELF:Gafgyt-KS [Trj]` |
| Avira | `TR/LINUX.Agent.AYQ` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.Mirai.10808` |
| ESET-NOD32 | `Linux/Mirai.FRY trojan` |
| Elastic | `Linux.Trojan.Gafgyt` |
| F-Secure | `Trojan.TR/LINUX.Agent.AYQ` |
| Google | `Detected` |
| Ikarus | `Trojan.Linux.Mirai` |
| Kaspersky | `HEUR:Backdoor.Linux.Mirai.h` |
| MaxSecure | `linux.gafgyt.181120.a.YR` |
| Microsoft 🛡️ | `Trojan:Script/Wacatac.C!ml` |
| Rising | `Backdoor.Mirai/Linux!1.14387 (CLASSIC)` |
| SentinelOne | `Static AI - Malicious ELF` |
| alibabacloud | `DDoS:Linux/Mirai.FVT` |
| huorong | `Backdoor/Linux.Mirai.lq` |

### [4e5a148f0b72efb77ff2…](https://bazaar.abuse.ch/sample/4e5a148f0b72efb77ff212a2977012a62db430c79b0d92012419adc4bbfd70e9/)

- **Familie:** CoinMiner
- **Erkannt von:** 45 von 73 Engines (61.6%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Trojan.GenericKD.78057588
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Trojan.GenericKD.78057588`

**Erkennende Engines (45/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Trojan.GenericKD.78057588` |
| APEX | `Malicious` |
| AVG | `Win32:Malware-gen` |
| AhnLab-V3 | `Trojan/Win32.Agent.R342010` |
| Antiy-AVL | `Trojan/Win32.Ymacco` |
| Arcabit | `Trojan.Generic.D4A71074` |
| Avast | `Win32:Malware-gen` |
| Avira | `TR/W32.Malware` |
| BitDefender 🛡️ | `Trojan.GenericKD.78057588` |
| CTX | `exe.trojan.generic` |
| ClamAV | `Win.Malware.Ymacco-9950875-0` |
| CrowdStrike | `win/malicious_confidence_90% (W)` |
| Cylance | `Unsafe` |
| Cynet | `Malicious (score: 100)` |
| DeepInstinct | `MALICIOUS` |
| DrWeb | `Trojan.BtcMine.3428` |
| ESET-NOD32 | `Win32/Mozi.B trojan` |
| Elastic | `malicious (high confidence)` |
| Emsisoft | `Trojan.GenericKD.78057588 (B)` |
| F-Secure | `Trojan.TR/W32.Malware` |
| Fortinet | `W32/GenericKD.4266!tr` |
| GData | `Win32.Trojan.PSE.1N4GYRX` |
| Google | `Detected` |
| Ikarus | `Trojan.Win32.Ymacco` |
| K7AntiVirus | `Riskware ( 0040eff71 )` |
| K7GW | `Riskware ( 0040eff71 )` |
| Malwarebytes | `Malware.AI.1764440642` |
| MaxSecure | `Trojan.Win.MxResIcn.Heur.Gen` |
| McAfeeD | `Trojan:Script/Genericfca.A` |
| MicroWorld-eScan | `Trojan.GenericKD.78057588` |
| Microsoft 🛡️ | `Trojan:Win32/Ymacco.ABAC` |
| NANO-Antivirus | `Trojan.Win32.Crytes.iejucj` |
| Rising | `Trojan.PhotoMiner!1.CF80 (RDMK:cmRtazqC8MN2246imdfSRyVfmmQF)` |
| SentinelOne | `Static AI - Suspicious PE` |
| Skyhigh | `BehavesLike.Win32.Dropper.vc` |
| Sophos | `Generic ML PUA (PUA)` |
| Symantec | `ML.Attribute.HighConfidence` |
| Tencent | `Trojan.Win32.Agent.hiv` |
| VBA32 | `Trojan.Wacatac` |
| VIPRE | `Trojan.GenericKD.78057588` |
| Varist | `W32/ASRisk.VTPS-9272` |
| VirIT | `Trojan.Win32.Genus.VTO` |
| Xcitium | `Worm.Win32.Bflient.~AD2@3d18gh` |
| alibabacloud | `Trojan:Win/Ymacco.AM76` |
| huorong | `HEUR:Trojan/Agent.cmw` |

### [f9740792f0150b50eef4…](https://bazaar.abuse.ch/sample/f9740792f0150b50eef49e2a7309911511ec75e92f02ffb8e7aa8d7317b37553/)

- **Familie:** VShell
- **Erkannt von:** 40 von 73 Engines (54.8%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Trojan-Downloader ( 005cf54f1 )
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (40/73):**

| Engine | Erkannter Name |
|--------|----------------|
| APEX | `Malicious` |
| AVG | `Win32:MalwareX-gen [Bd]` |
| AhnLab-V3 | `Trojan/Win.Generic.R794240` |
| Antiy-AVL | `Trojan[PSW]/MSIL.PureLogs` |
| Avast | `Win32:MalwareX-gen [Bd]` |
| Avira | `BDS/W32.MalwareX` |
| Bkav | `W32.Malware.BD953FD3` |
| ClamAV | `Win.Tool.Garble-10044180-0` |
| CrowdStrike | `win/malicious_confidence_90% (W)` |
| Cylance | `Unsafe` |
| Cynet | `Malicious (score: 100)` |
| DrWeb | `Trojan.PWS.Stealer.47468` |
| ESET-NOD32 | `WinGo/TrojanDownloader.Agent_AGen.C trojan` |
| Elastic | `malicious (high confidence)` |
| F-Secure | `Backdoor.BDS/W32.MalwareX` |
| Fortinet | `W32/Agent.C!tr.dldr` |
| GData | `Win32.Trojan.PSE.7CPSZ0` |
| Google | `Detected` |
| Gridinsoft | `Trojan.Win32.Agent.oa!s1` |
| Ikarus | `Trojan.Crypt` |
| K7AntiVirus | `Trojan-Downloader ( 005cf54f1 )` |
| K7GW | `Trojan-Downloader ( 005cf54f1 )` |
| Kaspersky | `Trojan-PSW.MSIL.PureLogs.abd` |
| Kingsoft | `malware.kb.a.812` |
| Malwarebytes | `Malware.AI.561839109` |
| McAfeeD | `ti!F9740792F015` |
| NANO-Antivirus | `Trojan.Win32.PureLogs.ljtoyi` |
| Panda | `Trj/Agenjid.A` |
| Rising | `Backdoor.VShell!1.13120 (CLASSIC)` |
| Sangfor | `Trojan.Win32.Save.a` |
| SentinelOne | `Static AI - Suspicious PE` |
| Sophos | `CXrep/MalGo-B` |
| Symantec | `ML.Attribute.HighConfidence` |
| Tencent | `Malware.Win32.Gencirc.14980b45` |
| Trapmine | `suspicious.low.ml.score` |
| TrendMicro-HouseCall | `Trojan.Win32.VSX.PE04CAR` |
| VBA32 | `TrojanPSW.MSIL.Convagent` |
| VirIT | `Trojan.Win32.Genus.ZIX` |
| Webroot | `Win.Trojan.Gen` |
| Zillya | `Downloader.AgentAGen.Win32.25668` |

### [cf8405fa5f4af8ddad83…](https://bazaar.abuse.ch/sample/cf8405fa5f4af8ddad8391cb7f90479f7b981705b4ab039d6a68d47b3e33e28e/)

- **Familie:** CoinMiner
- **Erkannt von:** 43 von 78 Engines (55.1%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Trojan.Generic.33560906
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Trojan.Generic.33560906`

**Erkennende Engines (43/78):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Trojan.Generic.33560906` |
| APEX | `Malicious` |
| AVG | `Win32:Malware-gen` |
| AhnLab-V3 | `Trojan/Win32.Agent.R342010` |
| Arcabit | `Trojan.Generic.D200194A` |
| Avast | `Win32:Malware-gen` |
| Avira | `HEUR/AGEN.1319641` |
| BitDefender 🛡️ | `Trojan.Generic.33560906` |
| Bkav | `W32.AIDetectMalware` |
| ClamAV | `Win.Malware.Ymacco-9950875-0` |
| CrowdStrike | `win/malicious_confidence_70% (W)` |
| Cybereason | `malicious.6e763f` |
| Cylance | `Unsafe` |
| Cynet | `Malicious (score: 100)` |
| DeepInstinct | `MALICIOUS` |
| DrWeb | `Trojan.BtcMine.3428` |
| Elastic | `malicious (high confidence)` |
| Emsisoft | `Trojan.Generic.33560906 (B)` |
| F-Secure | `Heuristic.HEUR/AGEN.1319641` |
| FireEye | `Generic.mg.2aa34616e763f314` |
| Fortinet | `W32/GenericKD.4266!tr` |
| GData | `Win32.Trojan.PSE.113J9WD` |
| Google | `Detected` |
| Ikarus | `Win32.Outbreak` |
| K7AntiVirus | `Riskware ( 0040eff71 )` |
| K7GW | `Riskware ( 0040eff71 )` |
| MAX | `malware (ai score=85)` |
| Malwarebytes | `Generic.Malware.AI.DDS` |
| McAfeeD | `ti!CF8405FA5F4A` |
| MicroWorld-eScan | `Trojan.Generic.33560906` |
| Microsoft 🛡️ | `Trojan:Win32/Ymacco.AA33` |
| NANO-Antivirus | `Trojan.Win32.Crytes.iejucj` |
| Panda | `Trj/CI.A` |
| SentinelOne | `Static AI - Suspicious PE` |
| Skyhigh | `BehavesLike.Win32.Generic.wc` |
| Sophos | `Generic ML PUA (PUA)` |
| Symantec | `ML.Attribute.HighConfidence` |
| VBA32 | `Trojan.BtcMine` |
| VIPRE | `Trojan.Generic.33560906` |
| Varist | `W32/S-f857af78!Eldorado` |
| VirIT | `Trojan.Win32.Genus.VTO` |
| Xcitium | `Worm.Win32.Bflient.~AD2@3d18gh` |
| alibabacloud | `Trojan` |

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

- **op-2026-023** (46×)
- **VShell** (41×)
- **exe** (34×)
- **elf** (31×)
- **honeypot** (21×)
- **Snowlight** (18×)
- **Windows** (18×)
- **x86-64** (17×)
- **Linux** (16×)
- **CoinMiner** (11×)
- **x86** (9×)
- **arm64** (8×)
- **cowrie** (7×)
- **Mach-O** (7×)
- **macho** (7×)

## Änderungen – 24h-Vergleich

- neu: **VShell** (41)
- ↓ **unbekannt** -27 (58→31)
- ↑ **CoinMiner** +8 (3→11)
- ↓ **Prometei** -2 (7→5)
- neu: **Hajime** (4)
- ↓ **Mirai** -10 (14→4)
- neu: **XorDDoS** (2)
- neu: **RemusStealer** (1)
- neu: **MopsStealer** (1)
- ↓ **njrat** -2 (3→1)
- weg: **Snowlight** (war 5)
- weg: **SNOWLIGHT** (war 2)

## Änderungen – 7d-Vergleich

- ↑ **VShell** +37 (4→41)
- ↓ **unbekannt** -20 (51→31)
- ↑ **CoinMiner** +10 (1→11)
- ↓ **Prometei** -1 (6→5)
- neu: **Hajime** (4)
- ↓ **Mirai** -17 (21→4)
- neu: **XorDDoS** (2)
- neu: **RemusStealer** (1)
- neu: **MopsStealer** (1)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 3.504 MB |
| σ Dateigröße | 3.148 MB |
| Ø Risiko-Score | 47.7/100 |
| Ø Klassifikations-Konfidenz | 47.8% |
| Samples mit VT | 5/101 |
| Samples mit MITRE | 5/101 |
| Eindeutige Familien | 10 |
| Eindeutige Tags | 44 |
| Unbekannte Familien | 13 (12.9%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 12:54 | [adead700f94a…](https://bazaar.abuse.ch/sample/adead700f94a46e9e87ae7a318f6c4c2113ef19cd4f8665553f6357bbe6da137/) | `elf` | unbekannt | 43.3 | – | – | 🇩🇪DE |
| 12:52 | [f3cf1b90e768…](https://bazaar.abuse.ch/sample/f3cf1b90e768f7814021a07cd2c717a0651a8988c1bd1b45cff4697ef99ce561/) | `exe` | unbekannt | 39.0 | – | – | 🇩🇪DE |
| 12:51 | [9c5cebb0eca4…](https://bazaar.abuse.ch/sample/9c5cebb0eca4e26839558e46d6e1656ba5529bb3a063dbf0858b9a3fc1bc4c07/) | `elf` | Hajime | 43.2 | – | – | 🇩🇪DE |
| 12:49 | [fa164d166383…](https://bazaar.abuse.ch/sample/fa164d166383b269018f147b9d3e647eb16ac6996ed3cd4b9a1f40c6b60609a4/) | `elf` | unbekannt | 43.2 | – | – | 🇩🇪DE |
| 12:49 | [f0b8d6b8f931…](https://bazaar.abuse.ch/sample/f0b8d6b8f93151fe84287083652d17241748e01f0797b6addddb11d392dd912a/) | `elf` | Mirai | 84.4 | – | – | 🇩🇪DE |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 06.12.2026 13:00 UTC*