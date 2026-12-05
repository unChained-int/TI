# MalwareBazaar – 05.12.2026 13:03 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `8c7f234429d2abf24af3…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **19** |
| Höchster Score | **95.4/100** – ea171c7453ea7e20… |
| Häufigste Familie | **unbekannt** (67x) |
| Häufigster Typ | **elf** (26x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 5 Samples |
| MITRE gemappt | 13 Samples |
| Ø Dateigröße | 5.07 MB (σ=20.89) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 26 | 25.7%  █████ |
| `ps1` | 22 | 21.8%  ████ |
| `exe` | 20 | 19.8%  ███ |
| `bat` | 17 | 16.8%  ███ |
| `js` | 9 | 8.9%  █ |
| `sh` | 5 | 5.0%   |
| `macho` | 1 | 1.0%   |
| `dll` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 67 | 66.3% |
| 2 | Mirai | 11 | 10.9% |
| 3 | CoinMiner | 7 | 6.9% |
| 4 | Prometei | 5 | 5.0% |
| 5 | RustyStealer | 2 | 2.0% |
| 6 | Trojan.GenericKD.81211431 | 1 | 1.0% |
| 7 | KillFiles | 1 | 1.0% |
| 8 | BlueBerryRAT | 1 | 1.0% |
| 9 | AsyncRAT | 1 | 1.0% |
| 10 | GodPotato | 1 | 1.0% |
| 11 | ValleyRAT | 1 | 1.0% |
| 12 | WannaCry | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Skript/Dropper | 36 | 35.6% | 35% |
| Linux-Malware | 14 | 13.9% | 45% |
| Loader | 13 | 12.9% | 75% |
| Botnet/IoT | 11 | 10.9% | 95% |
| Windows-Malware | 8 | 7.9% | 35% |
| Cryptominer | 6 | 5.9% | 75% |
| RAT | 4 | 4.0% | 85% |
| Andere / Unbekannt | 3 | 3.0% | 20% |
| Trojaner | 3 | 3.0% | 65% |
| Infostealer | 2 | 2.0% | 75% |
| Ransomware | 1 | 1.0% | 95% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 19 | 18.8% |
| 🟠 HOCH | 21 | 20.8% |
| 🟡 MITTEL | 58 | 57.4% |
| 🟢 NIEDRIG | 3 | 3.0% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [ea171c7453ea7e…](https://bazaar.abuse.ch/sample/ea171c7453ea7e208b2ee85b754299853bc4a0f36a9466abe26639611be375ba/) | WannaCry | Ransomware | **95.4** | 🔴 KRITISCH | – | – | ? |
| [77f2f4dc1ea9a7…](https://bazaar.abuse.ch/sample/77f2f4dc1ea9a7974485bfa75f22141dfd2e23085cd7352a1b1370e3a9a469ad/) | AsyncRAT | RAT | **87.7** | 🔴 KRITISCH | – | – | ? |
| [764b22d9f92d6c…](https://bazaar.abuse.ch/sample/764b22d9f92d6c7647f57c88628a46179a3f4c42534202cccd29d97a293604bb/) | Mirai | Botnet/IoT | **84.5** | 🔴 KRITISCH | – | – | ? |
| [87c6de31ea7772…](https://bazaar.abuse.ch/sample/87c6de31ea777258af11827b0639eadad52e990604450c6c34fd951628089686/) | Mirai | Botnet/IoT | **84.5** | 🔴 KRITISCH | – | – | ? |
| [92a010752363ae…](https://bazaar.abuse.ch/sample/92a010752363ae126e31b5be1c21cefef81debff4385cdb332bfbbe605cabc63/) | Mirai | Botnet/IoT | **84.5** | 🔴 KRITISCH | – | – | ? |
| [bd39f51b9c7099…](https://bazaar.abuse.ch/sample/bd39f51b9c70992b61ec7e3ca5452e500e00958d0c227e931ab3b2ace6f6066e/) | Mirai | Botnet/IoT | **84.5** | 🔴 KRITISCH | – | – | ? |
| [c9b840d2479752…](https://bazaar.abuse.ch/sample/c9b840d24797520540b7a71b4e75ac7d7d9f5b8fc46d522983cabbc9d19f1651/) | Mirai | Botnet/IoT | **84.3** | 🔴 KRITISCH | – | – | ? |
| [dffaa3b6fc301e…](https://bazaar.abuse.ch/sample/dffaa3b6fc301eee556a645fedc16e37be496abaaae197ebfd0558956c9b12a6/) | Mirai | Botnet/IoT | **84.3** | 🔴 KRITISCH | – | – | ? |
| [9d02617c006692…](https://bazaar.abuse.ch/sample/9d02617c00669202207dba5397b687a0ef365e3eaf13f9b6daf5f05d160a11b2/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |
| [0a65712b0d8aa1…](https://bazaar.abuse.ch/sample/0a65712b0d8aa13463c6e43143c961d50a514e7022a9884492ff49b78a02c417/) | Mirai | Botnet/IoT | **84.1** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.2% Erkennungsrate (6690/8243 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.0% | 23/25 |
| 2 | Microsoft 🛡️ | 81.2% | 6690/8243 |
| 3 | McAfee-GW-Edition | 80.0% | 4/5 |
| 4 | MAX | 80.0% | 8/10 |
| 5 | ESET-NOD32 | 77.5% | 6387/8243 |
| 6 | Kaspersky | 75.4% | 6212/8242 |
| 7 | Ad-Aware | 75.0% | 3/4 |
| 8 | Google | 71.3% | 5872/8239 |
| 9 | Rising | 68.7% | 5659/8243 |
| 10 | Varist | 66.1% | 5449/8238 |
| 11 | Tencent | 65.3% | 5237/8017 |
| 12 | Avast | 65.0% | 5352/8239 |
| 13 | AVG | 65.0% | 5352/8238 |
| 14 | huorong | 61.2% | 5036/8235 |
| 15 | McAfeeD | 61.2% | 5043/8235 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 40 | 39.6% |
| 🪟 Windows | 34 | 33.7% |
| 📦 Archiv | 17 | 16.8% |
| ❓ Unbekannt | 9 | 8.9% |
| 🍎 macOS | 1 | 1.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 88 | 87.1% |
| Drive-By / Exploit-Kit | 9 | 8.9% |
| Trojanisierte Software | 2 | 2.0% |
| MaaS-Loader | 1 | 1.0% |
| Exploit / N-Day | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇺🇸 US | 54 | 53.5% |
| 2 | 🇩🇪 DE | 30 | 29.7% |
| 3 | 🇫🇷 FR | 13 | 12.9% |
| 4 | 🇪🇸 ES | 1 | 1.0% |
| 5 | 🇸🇬 SG | 1 | 1.0% |
| 6 | 🌐 LT | 1 | 1.0% |
| 7 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 13 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 11 |
| Lateral Movement | 11 |
| Command and Control | 2 |
| Execution | 1 |
| Collection | 1 |

<details><summary>77f2f4dc1ea9a7974485… – AsyncRAT | 🔴 KRITISCH 87.7/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Execution | [T1059](https://attack.mitre.org/techniques/T1059/) | Command and Scripting Interpreter |

</details>
<details><summary>764b22d9f92d6c7647f5… – Mirai | 🔴 KRITISCH 84.5/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>87c6de31ea777258af11… – Mirai | 🔴 KRITISCH 84.5/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>92a010752363ae126e31… – Mirai | 🔴 KRITISCH 84.5/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [77b441c305bc7cc975e5…](https://bazaar.abuse.ch/sample/77b441c305bc7cc975e554170ea0baa00cdeca88b8edcac4db4ba639ff5e2314/)

- **Familie:** Trojan.GenericKD.81211431
- **Erkannt von:** 30 von 73 Engines (41.1%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Trojan.GenericKD.81211431
- **VT-Reputation:** 0
- **Microsoft Defender:** ✓ **JA** – `Trojan.GenericKD.81211431`

**Erkennende Engines (30/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Trojan.GenericKD.81211431` |
| AhnLab-V3 | `Exploit/Shell.Generic.S2239` |
| Arcabit | `Trojan.Generic.D4D73027` |
| Avira | `PUA/BAT.Scanner.Q` |
| BitDefender 🛡️ | `Trojan.GenericKD.81211431` |
| CTX | `script.trojan.generic` |
| Cynet | `Malicious (score: 99)` |
| ESET-NOD32 | `Linux/HackTool.ExploitSuggester.A application` |
| Emsisoft | `Trojan.GenericKD.81211431 (B)` |
| F-Secure | `PotentialRisk.PUA/BAT.Scanner.Q` |
| GData | `Trojan.GenericKD.81211431` |
| Google | `Detected` |
| Ikarus | `PUA.Linux.Hacktool` |
| Kaspersky | `HEUR:HackTool.Shell.ExploitSuggester.a` |
| Lionic | `Hacktool.Script.ExploitSuggester.3!c` |
| MaxSecure | `Trojan.Malware.367838151.susgen.npe` |
| McAfeeD | `ti!77B441C305BC` |
| MicroWorld-eScan | `Trojan.GenericKD.81211431` |
| Microsoft 🛡️ | `HackTool:SH/LinuxExploitSuggest.A` |
| Skyhigh | `Artemis!PUP` |
| Sophos | `ATK/ExplSug-A` |
| Symantec | `Trojan.Gen.NPE` |
| Tencent | `HackTool.Script.Suggester.lb` |
| TrendMicro | `HackTool.SH.ExploitSuggester.SMA` |
| TrendMicro-HouseCall | `HackTool.SH.ExploitSuggester.SMA` |
| VIPRE | `Trojan.GenericKD.81211431` |
| Varist | `ABApplication.SI` |
| ZoneAlarm | `ATK/ExplSug-A` |
| alibabacloud | `HackTool:Linux/ExploitSuggester.A` |
| huorong | `HackTool/Linux.ExploitSuggester.a` |

### [4238b1487bc48aed04f6…](https://bazaar.abuse.ch/sample/4238b1487bc48aed04f69d3aa9dd0d191e78edc661dadc3de1296bef529232ef/)

- **Familie:** KillFiles
- **Erkannt von:** 2 von 73 Engines (2.7%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** Trojan/Linux.KillFiles.d
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (2/73):**

| Engine | Erkannter Name |
|--------|----------------|
| SentinelOne | `Static AI - Suspicious ELF` |
| huorong | `Trojan/Linux.KillFiles.d` |

### [2e4c36a1f525e990907a…](https://bazaar.abuse.ch/sample/2e4c36a1f525e990907af3acec5284bf5db0b6134ee676bb8fcf959f1377781f/)

- **Familie:** RustyStealer
- **Erkannt von:** 25 von 73 Engines (34.2%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Gen:Variant.Doina.136705
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Gen:Variant.Doina.136705`

**Erkennende Engines (25/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Gen:Variant.Doina.136705` |
| Arcabit | `Trojan.Doina.D21601` |
| BitDefender 🛡️ | `Gen:Variant.Doina.136705` |
| CTX | `exe.unknown.generic` |
| CrowdStrike | `win/malicious_confidence_60% (W)` |
| DeepInstinct | `MALICIOUS` |
| Emsisoft | `Gen:Variant.Doina.136705 (B)` |
| GData | `Gen:Variant.Doina.136705` |
| Google | `Detected` |
| Ikarus | `Trojan.Multi.Generic` |
| Kaspersky | `UDS:DangerousObject.Multi.Generic` |
| Kingsoft | `Win32.Troj.Unknown.a` |
| Lionic | `Trojan.Win32.Generic.4!c` |
| MaxSecure | `Trojan.Malware.732810622.susgen` |
| McAfeeD | `ti!2E4C36A1F525` |
| MicroWorld-eScan | `Gen:Variant.Doina.136705` |
| Paloalto | `generic.ml` |
| Sangfor | `Trojan.Win32.Agent.Vv6w` |
| Symantec | `ML.Attribute.HighConfidence` |
| Trapmine | `malicious.moderate.ml.score` |
| TrellixENS | `Artemis!DCC46757645E` |
| TrendMicro-HouseCall | `Trojan.Win64.Gen.TL0101KA26ZE` |
| VIPRE | `Gen:Variant.Doina.136705` |
| Varist | `W64/ABTrojan.PGTW-2044` |
| alibabacloud | `Software:Multi/Generic.Gen` |

### [21ae69f800277303a3e0…](https://bazaar.abuse.ch/sample/21ae69f800277303a3e08027441943ed8bae16af5d756a95e652164ba866e122/)

- **Familie:** Agent
- **Erkannt von:** 1 von 73 Engines (1.4%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** HEUR:TrojanDownloader/BAT.Agent.g
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (1/73):**

| Engine | Erkannter Name |
|--------|----------------|
| huorong | `HEUR:TrojanDownloader/BAT.Agent.g` |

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

- **elf** (26×)
- **FakeCheat** (23×)
- **Roblox** (23×)
- **ps1** (22×)
- **exe** (20×)
- **bat** (17×)
- **github** (17×)
- **zip** (17×)
- **honeypot** (13×)
- **Mirai** (11×)
- **exploit-loader** (9×)
- **js** (9×)
- **PowerShell** (9×)
- **CoinMiner** (7×)
- **stager** (6×)

## Änderungen – 24h-Vergleich

- ↑ **unbekannt** +17 (50→67)
- ↓ **Mirai** -16 (27→11)
- neu: **CoinMiner** (7)
- ↑ **Prometei** +1 (4→5)
- neu: **RustyStealer** (2)
- neu: **Trojan.GenericKD.81211431** (1)
- neu: **KillFiles** (1)
- neu: **BlueBerryRAT** (1)
- neu: **AsyncRAT** (1)
- neu: **GodPotato** (1)
- weg: **VShell** (war 16)

## Änderungen – 7d-Vergleich

- ↑ **unbekannt** +21 (46→67)
- ↓ **Mirai** -9 (20→11)
- ↑ **CoinMiner** +6 (1→7)
- ↓ **Prometei** -2 (7→5)
- neu: **RustyStealer** (2)
- neu: **Trojan.GenericKD.81211431** (1)
- neu: **KillFiles** (1)
- neu: **BlueBerryRAT** (1)
- neu: **GodPotato** (1)
- weg: **SalatStealer** (war 2)
- weg: **VShell** (war 4)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 5.069 MB |
| σ Dateigröße | 20.894 MB |
| Ø Risiko-Score | 53.8/100 |
| Ø Klassifikations-Konfidenz | 54.3% |
| Samples mit VT | 5/101 |
| Samples mit MITRE | 13/101 |
| Eindeutige Familien | 14 |
| Eindeutige Tags | 45 |
| Unbekannte Familien | 3 (3.0%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 13:01 | [4a57562e1489…](https://bazaar.abuse.ch/sample/4a57562e1489a8fb745e40454e790b8aea4c44d5ae976b7861acc5ff0b8875fe/) | `ps1` | unbekannt | 39.1 | – | – | 🇺🇸US |
| 13:01 | [edc9ed64ab6a…](https://bazaar.abuse.ch/sample/edc9ed64ab6ab3f911220ba8cfcd1c07138f3c3539fa2ee02c82cb4068142451/) | `ps1` | unbekannt | 39.1 | – | – | 🇺🇸US |
| 13:01 | [bf39ad3ba908…](https://bazaar.abuse.ch/sample/bf39ad3ba908fbac73d5decac5c5ec859ba6de186257c395955a45e7d071ef46/) | `ps1` | unbekannt | 39.1 | – | – | 🇺🇸US |
| 13:01 | [fe4af85e6be7…](https://bazaar.abuse.ch/sample/fe4af85e6be7afd4e7fed36896a4cc32623b5ef72c0e53800e5df1ee11b7dc05/) | `elf` | unbekannt | 43.3 | – | – | 🇩🇪DE |
| 13:01 | [b113dc41d6f7…](https://bazaar.abuse.ch/sample/b113dc41d6f792876dccc49b154a29c22fe7f9d53ec8f00b18f634b6edc80e7c/) | `ps1` | unbekannt | 39.1 | – | – | 🇺🇸US |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 05.12.2026 13:03 UTC*