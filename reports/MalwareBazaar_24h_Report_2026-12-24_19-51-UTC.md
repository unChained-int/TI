# MalwareBazaar – 24.12.2026 19:51 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `93ef52eef6e78c673491…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **30** |
| Höchster Score | **85.6/100** – 91e992553d0422b4… |
| Häufigste Familie | **unbekannt** (62x) |
| Häufigster Typ | **elf** (56x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 4 Samples |
| MITRE gemappt | 25 Samples |
| Ø Dateigröße | 5.78 MB (σ=10.28) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 56 | 55.4%  ███████████ |
| `apk` | 22 | 21.8%  ████ |
| `exe` | 9 | 8.9%  █ |
| `sh` | 8 | 7.9%  █ |
| `gz` | 3 | 3.0%   |
| `zip` | 2 | 2.0%   |
| `js` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 62 | 61.4% |
| 2 | Mirai | 17 | 16.8% |
| 3 | Prometei | 9 | 8.9% |
| 4 | Gafgyt | 7 | 6.9% |
| 5 | Bash | 1 | 1.0% |
| 6 | CoinMiner | 1 | 1.0% |
| 7 | SolarisLoader | 1 | 1.0% |
| 8 | Dakkatoni | 1 | 1.0% |
| 9 | Mozi | 1 | 1.0% |
| 10 | njrat | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Linux-Malware | 29 | 28.7% | 45% |
| Botnet/IoT | 26 | 25.7% | 94% |
| Android-Malware | 17 | 16.8% | 45% |
| Andere / Unbekannt | 11 | 10.9% | 20% |
| Trojaner | 5 | 5.0% | 75% |
| Windows-Malware | 5 | 5.0% | 35% |
| Cryptominer | 4 | 4.0% | 75% |
| Loader | 2 | 2.0% | 70% |
| Skript/Dropper | 1 | 1.0% | 35% |
| RAT | 1 | 1.0% | 95% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 30 | 29.7% |
| 🟠 HOCH | 8 | 7.9% |
| 🟡 MITTEL | 51 | 50.5% |
| 🟢 NIEDRIG | 12 | 11.9% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [91e992553d0422…](https://bazaar.abuse.ch/sample/91e992553d0422b43fe0c70c6128531cdf4da7c641dcb5ca3f972388575a9f6b/) | Gafgyt | Botnet/IoT | **85.6** | 🔴 KRITISCH | 8.1% | ⚠️ KAUM ERKANNT | ✗ |
| [d9942036dd8f82…](https://bazaar.abuse.ch/sample/d9942036dd8f823fb2c9c443c90d791d24cf8108584ba2fb7b281a4f6be05eec/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |
| [6432200f39bff2…](https://bazaar.abuse.ch/sample/6432200f39bff24c16fd278244a60859d64ff1f9b805274ba3d71535b8e25b9c/) | Mirai | Botnet/IoT | **83.9** | 🔴 KRITISCH | – | – | ? |
| [2494d8745ee527…](https://bazaar.abuse.ch/sample/2494d8745ee5271b1e4ee6f8233c5f14d5a2720e8d5ebbc178e3f79ac2f2aafe/) | Mirai | Botnet/IoT | **83.5** | 🔴 KRITISCH | – | – | ? |
| [7590ac72dbbcd5…](https://bazaar.abuse.ch/sample/7590ac72dbbcd5636b762bc275343b5fd67afddacb81e8e35c93ed52e7d64718/) | Mirai | Botnet/IoT | **83.5** | 🔴 KRITISCH | – | – | ? |
| [07c1ba69ca5417…](https://bazaar.abuse.ch/sample/07c1ba69ca541754cb151fb1f566bc32efa13b2bc49f8f16e3f5f16741fd26ed/) | Mirai | Botnet/IoT | **83.5** | 🔴 KRITISCH | – | – | ? |
| [34619ef3e37175…](https://bazaar.abuse.ch/sample/34619ef3e371751803f7df56ff044378a0afba7abb0f7cc28c4a3c989171b88d/) | Mirai | Botnet/IoT | **83.5** | 🔴 KRITISCH | – | – | ? |
| [7e13f01f6fda3b…](https://bazaar.abuse.ch/sample/7e13f01f6fda3baa11e5081a860e8e91063947e86dd17c95d3e470523c56cf54/) | Mirai | Botnet/IoT | **83.5** | 🔴 KRITISCH | – | – | ? |
| [09b92bf4f4afe8…](https://bazaar.abuse.ch/sample/09b92bf4f4afe8e660823ec41538296c48eb298c0f3be8a8f82a2e9a746afc4c/) | Mirai | Botnet/IoT | **83.5** | 🔴 KRITISCH | – | – | ? |
| [39114348505c04…](https://bazaar.abuse.ch/sample/39114348505c041bcf66a521d544441640448026ced25ab2731bdbecf17da29d/) | Mirai | Botnet/IoT | **83.5** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.0% Erkennungsrate (6850/8453 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.0% | 6850/8453 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.5% | 6548/8453 |
| 6 | Ad-Aware | 75.0% | 3/4 |
| 7 | Kaspersky | 74.9% | 6327/8452 |
| 8 | Google | 71.3% | 6023/8449 |
| 9 | Rising | 68.6% | 5802/8453 |
| 10 | Varist | 66.1% | 5581/8448 |
| 11 | Tencent | 65.0% | 5350/8227 |
| 12 | Avast | 64.7% | 5464/8449 |
| 13 | AVG | 64.7% | 5464/8448 |
| 14 | Tamiza | 63.5% | 101/159 |
| 15 | huorong | 61.1% | 5162/8444 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 65 | 64.4% |
| 🤖 Android | 22 | 21.8% |
| 🪟 Windows | 9 | 8.9% |
| ❓ Unbekannt | 4 | 4.0% |
| 📦 Archiv | 1 | 1.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 77 | 76.2% |
| APK-Sideloading | 22 | 21.8% |
| MaaS-Loader | 1 | 1.0% |
| Drive-By / Exploit-Kit | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 57 | 56.4% |
| 2 | 🇺🇸 US | 21 | 20.8% |
| 3 | 🇮🇳 IN | 5 | 5.0% |
| 4 | 🇳🇱 NL | 4 | 4.0% |
| 5 | 🇨🇿 CZ | 4 | 4.0% |
| 6 | 🇨🇭 CH | 3 | 3.0% |
| 7 | 🇫🇷 FR | 2 | 2.0% |
| 8 | 🇸🇬 SG | 1 | 1.0% |
| 9 | 🇨🇦 CA | 1 | 1.0% |
| 10 | 🌐 CL | 1 | 1.0% |
| 11 | 🇭🇺 HU | 1 | 1.0% |
| 12 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 25 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 21 |
| Lateral Movement | 21 |
| Impact | 3 |
| Command and Control | 1 |
| Collection | 1 |

<details><summary>d9942036dd8f823fb2c9… – Mirai | 🔴 KRITISCH 84.2/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>6432200f39bff24c16fd… – Mirai | 🔴 KRITISCH 83.9/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>2494d8745ee5271b1e4e… – Mirai | 🔴 KRITISCH 83.5/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>7590ac72dbbcd5636b76… – Mirai | 🔴 KRITISCH 83.5/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [eb791b3d3b4508b556c8…](https://bazaar.abuse.ch/sample/eb791b3d3b4508b556c8bb0b01e9387cf0a7e00c4a8bd26c259453a13bd71be2/)

- **Familie:** Bash
- **Erkannt von:** 19 von 74 Engines (25.7%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Generic.Bash.Downloader.2.679BE0BE
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Generic.Bash.Downloader.2.679BE0BE`

**Erkennende Engines (19/74):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Generic.Bash.Downloader.2.679BE0BE` |
| AVG | `BV:Downloader-BQZ [Drp]` |
| Arcabit | `Generic.Bash.Downloader.2.679BE0BE` |
| Avast | `BV:Downloader-BQZ [Drp]` |
| Avira | `DR/BAT.Downloader.BQZ` |
| BitDefender 🛡️ | `Generic.Bash.Downloader.2.679BE0BE` |
| CTX | `script.downloader.bash` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.DownLoader.3136` |
| ESET-NOD32 | `Linux/TrojanDownloader.SH.GAH trojan` |
| Emsisoft | `Generic.Bash.Downloader.2.679BE0BE (B)` |
| F-Secure | `Dropper.DR/BAT.Downloader.BQZ` |
| Fortinet | `PowerShell/Dloader.BQZ!tr` |
| GData | `Generic.Bash.Downloader.2.679BE0BE` |
| Google | `Detected` |
| Ikarus | `Trojan-Downloader.Linux.Sh` |
| MicroWorld-eScan | `Generic.Bash.Downloader.2.679BE0BE` |
| VIPRE | `Generic.Bash.Downloader.2.679BE0BE` |
| huorong | `TrojanDownloader/Linux.Shell.gh` |

### [91e992553d0422b43fe0…](https://bazaar.abuse.ch/sample/91e992553d0422b43fe0c70c6128531cdf4da7c641dcb5ca3f972388575a9f6b/)

- **Familie:** Gafgyt
- **Erkannt von:** 6 von 74 Engines (8.1%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** HEUR:Trojan.Linux.Agent.vj
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (6/74):**

| Engine | Erkannter Name |
|--------|----------------|
| Antiy-AVL | `Trojan[Backdoor]/Linux.Mirai` |
| DrWeb | `Linux.BackDoor.Armada.1` |
| Kaspersky | `HEUR:Trojan.Linux.Agent.vj` |
| Microsoft 🛡️ | `Backdoor:Linux/Gafgyt.BF!MTB` |
| Rising | `Backdoor.Mirai/Linux!1.142AC (CLASSIC)` |
| SentinelOne | `Static AI - Suspicious ELF` |

### [3340b1f5201bfdc5fe61…](https://bazaar.abuse.ch/sample/3340b1f5201bfdc5fe613b2ab6044985c3cf68b5ed6a4557c04bf8eb99264995/)

- **Familie:** SolarisLoader
- **Erkannt von:** 49 von 74 Engines (66.2%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Gen:Heur.Mint.Zard.45
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Gen:Heur.Mint.Zard.45`

**Erkennende Engines (49/74):**

| Engine | Erkannter Name |
|--------|----------------|
| APEX | `Malicious` |
| AVG | `Win64:MalwareX-gen [Misc]` |
| Antiy-AVL | `Trojan/Win32.Loader` |
| Arcabit | `Trojan.Mint.Zard.45` |
| Avast | `Win64:MalwareX-gen [Misc]` |
| Avira | `TR/W64.Agent` |
| BitDefender 🛡️ | `Gen:Heur.Mint.Zard.45` |
| Bkav | `W32.Malware.DF817666` |
| CTX | `exe.unknown.generic` |
| CrowdStrike | `win/malicious_confidence_100% (D)` |
| Cylance | `Unsafe` |
| Cynet | `Malicious (score: 99)` |
| DeepInstinct | `MALICIOUS` |
| DrWeb | `Trojan.Inject7.26466` |
| ESET-NOD32 | `Win64/Agent_AGen.SRW trojan` |
| Elastic | `malicious (high confidence)` |
| Emsisoft | `Gen:Heur.Mint.Zard.45 (B)` |
| F-Secure | `Trojan.TR/W64.Agent` |
| Fortinet | `W64/Agent.JDK!tr` |
| GData | `Gen:Heur.Mint.Zard.45` |
| Google | `Detected` |
| Gridinsoft | `Trojan.Win64.Agent.sa` |
| Ikarus | `Trojan.SuspectCRC` |
| Kaspersky | `UDS:DangerousObject.Multi.Generic` |
| Kingsoft | `malware.kb.a.1000` |
| Lionic | `Trojan.Win32.Loader.4!c` |
| Malwarebytes | `Generic.Malware/Suspicious` |
| MaxSecure | `Trojan.W64.061126.MintZard.YR` |
| McAfeeD | `ti!3340B1F5201B` |
| MicroWorld-eScan | `Gen:Heur.Mint.Zard.45` |
| Microsoft 🛡️ | `Trojan:Win64/Solarisloader.BA!MTB` |
| Paloalto | `generic.ml` |
| Rising | `Trojan.Agent!8.B1E (TFE:2:V6dpG7DkO7F)` |
| Sangfor | `Trojan.Win64.Agent.Vq28` |
| SentinelOne | `Static AI - Suspicious PE` |
| Skyhigh | `BehavesLike.Win64.Dropper.ch` |
| Sophos | `Mal/Generic-S` |
| Symantec | `ML.Attribute.HighConfidence` |
| Tamiza | `ML:Win64/Generic.T5` |
| Tencent | `Win32.Trojan.Loader.Bdhl` |
| Trapmine | `malicious.moderate.ml.score` |
| TrellixENS | `Artemis!1020AD0D9F5B` |
| TrendMicro | `Trojan.Win32.SOLARISLOADER.USBLLN26` |
| TrendMicro-HouseCall | `Trojan.Win32.SOLARISLOADER.USBLLN26` |
| VIPRE | `Gen:Heur.Mint.Zard.45` |
| Varist | `W64/ABTrojan.ZSQV-3642` |
| VirIT | `Trojan.Win64.Gen_Heur.A` |
| alibabacloud | `Trojan:Win/Agent_AGen.SVL` |
| huorong | `HVM:Trojan/Injector.gen!A` |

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

- **elf** (57×)
- **honeypot** (28×)
- **apk** (22×)
- **Mirai** (21×)
- **Torii** (20×)
- **TAJAPPS** (16×)
- **Prometei** (9×)
- **sh** (8×)
- **Gafgyt** (8×)
- **cowrie** (8×)
- **exe** (7×)
- **mips** (6×)
- **Android** (5×)
- **Dropper** (5×)
- **Malware** (5×)

## Änderungen – 24h-Vergleich

- ↑ **unbekannt** +20 (42→62)
- ↓ **Mirai** -22 (39→17)
- neu: **Gafgyt** (7)
- neu: **Bash** (1)
- neu: **CoinMiner** (1)
- neu: **SolarisLoader** (1)
- neu: **Dakkatoni** (1)
- neu: **Mozi** (1)
- weg: **ConnectWise** (war 2)

## Änderungen – 7d-Vergleich

- ↑ **unbekannt** +20 (42→62)
- ↓ **Mirai** -14 (31→17)
- ↑ **Prometei** +3 (6→9)
- neu: **Gafgyt** (7)
- neu: **Bash** (1)
- neu: **SolarisLoader** (1)
- neu: **Dakkatoni** (1)
- neu: **Mozi** (1)
- weg: **VisionBot** (war 6)
- weg: **FunStealer** (war 3)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 5.775 MB |
| σ Dateigröße | 10.281 MB |
| Ø Risiko-Score | 54.2/100 |
| Ø Klassifikations-Konfidenz | 58.0% |
| Samples mit VT | 4/101 |
| Samples mit MITRE | 25/101 |
| Eindeutige Familien | 10 |
| Eindeutige Tags | 50 |
| Unbekannte Familien | 11 (10.9%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 19:50 | [87e67137763a…](https://bazaar.abuse.ch/sample/87e67137763affc4801225778ddb0dd2f156cf3726ec1aa6e9c3e1440665900c/) | `elf` | unbekannt | 43.3 | – | – | 🇩🇪DE |
| 19:50 | [60b243f42275…](https://bazaar.abuse.ch/sample/60b243f42275ef37c77ba7016d0b60a108ed627364ea483b6633b57ecf874c98/) | `elf` | unbekannt | 43.3 | – | – | 🇩🇪DE |
| 19:46 | [590f024d3092…](https://bazaar.abuse.ch/sample/590f024d309225c43c1167b0e0536bcbf9296179f4dfdf4b8484e2897a502664/) | `sh` | unbekannt | 32.7 | – | – | 🇩🇪DE |
| 19:46 | [58c155e1b832…](https://bazaar.abuse.ch/sample/58c155e1b832e0f517ca0215c626cfda92eb5f1fa43568caeb7f99474343d6a4/) | `sh` | unbekannt | 32.7 | – | – | 🇩🇪DE |
| 19:46 | [b6f85b26041a…](https://bazaar.abuse.ch/sample/b6f85b26041aabf7393c323af17cef78ef22ac13a3f4d7807ddba5cc86d0323d/) | `sh` | unbekannt | 32.7 | – | – | 🇩🇪DE |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 24.12.2026 19:51 UTC*