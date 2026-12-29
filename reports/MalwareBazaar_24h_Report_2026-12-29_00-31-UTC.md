# MalwareBazaar – 29.12.2026 00:31 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `93ef52eef6e78c673491…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **61** |
| Höchster Score | **88.9/100** – 535a28791d4adc75… |
| Häufigste Familie | **Mirai** (55x) |
| Häufigster Typ | **elf** (67x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 5 Samples |
| MITRE gemappt | 59 Samples |
| Ø Dateigröße | 1.76 MB (σ=5.38) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 67 | 66.3%  █████████████ |
| `sh` | 12 | 11.9%  ██ |
| `zip` | 7 | 6.9%  █ |
| `exe` | 7 | 6.9%  █ |
| `jar` | 3 | 3.0%   |
| `apk` | 2 | 2.0%   |
| `macho` | 1 | 1.0%   |
| `vbs` | 1 | 1.0%   |
| `iso` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | Mirai | 55 | 54.5% |
| 2 | unbekannt | 33 | 32.7% |
| 3 | Prometei | 5 | 5.0% |
| 4 | SilentNet | 3 | 3.0% |
| 5 | njrat | 3 | 3.0% |
| 6 | SVCStealer | 1 | 1.0% |
| 7 | CatStorm | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Botnet/IoT | 55 | 54.5% | 95% |
| Andere / Unbekannt | 19 | 18.8% | 20% |
| Linux-Malware | 10 | 9.9% | 45% |
| Windows-Malware | 3 | 3.0% | 35% |
| Cryptominer | 3 | 3.0% | 75% |
| RAT | 3 | 3.0% | 95% |
| Loader | 2 | 2.0% | 75% |
| Android-Malware | 2 | 2.0% | 45% |
| Infostealer | 2 | 2.0% | 75% |
| Skript/Dropper | 1 | 1.0% | 35% |
| Trojaner | 1 | 1.0% | 65% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 61 | 60.4% |
| 🟠 HOCH | 5 | 5.0% |
| 🟡 MITTEL | 16 | 15.8% |
| 🟢 NIEDRIG | 19 | 18.8% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [535a28791d4adc…](https://bazaar.abuse.ch/sample/535a28791d4adc7549a9ff06bfe8806596bc88af8e839bbc5a854571309cc01c/) | njrat | RAT | **88.9** | 🔴 KRITISCH | – | – | ? |
| [15b9b7518d8038…](https://bazaar.abuse.ch/sample/15b9b7518d80382d27905ab5f2fd023da5f3c9422c0c11bd12c94f9f0c8ce9a7/) | njrat | RAT | **88.2** | 🔴 KRITISCH | – | – | ? |
| [bfad7fc2179569…](https://bazaar.abuse.ch/sample/bfad7fc21795699165ac941ff5c71e2246f639a678adb462fd356717862ec548/) | Mirai | Botnet/IoT | **84.1** | 🔴 KRITISCH | – | – | ? |
| [5d3a41e1b61d80…](https://bazaar.abuse.ch/sample/5d3a41e1b61d80a50878f2511a5de5ab1fe83a908e7efaf6b4e371d04555c89b/) | Mirai | Botnet/IoT | **84.0** | 🔴 KRITISCH | – | – | ? |
| [374bd7f872f4a4…](https://bazaar.abuse.ch/sample/374bd7f872f4a44b15540fcf83b903053559e4b1074f763ce17c87a637e82534/) | Mirai | Botnet/IoT | **84.0** | 🔴 KRITISCH | – | – | ? |
| [0112472adbbf3e…](https://bazaar.abuse.ch/sample/0112472adbbf3ee6e4813740edef497768d27c00a0bfafa48ea664cd134a3e06/) | Mirai | Botnet/IoT | **84.0** | 🔴 KRITISCH | – | – | ? |
| [e4bb05e27c60f1…](https://bazaar.abuse.ch/sample/e4bb05e27c60f1e8e6ce49ea60e1b3a03fd6927c41fa215b63de375677d59778/) | Mirai | Botnet/IoT | **84.0** | 🔴 KRITISCH | – | – | ? |
| [3a0162e5dd23d3…](https://bazaar.abuse.ch/sample/3a0162e5dd23d3b5ff039cc9548df628187833f1e8c1737d0022ebda70d2879c/) | Mirai | Botnet/IoT | **84.0** | 🔴 KRITISCH | – | – | ? |
| [0c0d48e057098e…](https://bazaar.abuse.ch/sample/0c0d48e057098ee4f65fe767ec0ceaa20d1884679bd8cd5fca7e172955fefe65/) | Mirai | Botnet/IoT | **84.0** | 🔴 KRITISCH | – | – | ? |
| [6831631958530d…](https://bazaar.abuse.ch/sample/6831631958530d49e28daba1681c125a57068a58225d78909d8b053b41d84d87/) | Mirai | Botnet/IoT | **83.9** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.0% Erkennungsrate (6903/8520 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.0% | 6903/8520 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.4% | 6596/8520 |
| 6 | Ad-Aware | 75.0% | 3/4 |
| 7 | Kaspersky | 74.8% | 6371/8519 |
| 8 | Google | 71.3% | 6073/8516 |
| 9 | Rising | 68.6% | 5846/8520 |
| 10 | Tamiza | 68.6% | 153/223 |
| 11 | Varist | 66.0% | 5621/8515 |
| 12 | Tencent | 65.0% | 5392/8294 |
| 13 | Avast | 64.7% | 5509/8516 |
| 14 | AVG | 64.7% | 5509/8515 |
| 15 | huorong | 61.2% | 5206/8511 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 82 | 81.2% |
| 🪟 Windows | 7 | 6.9% |
| 📦 Archiv | 6 | 5.9% |
| ❓ Unbekannt | 3 | 3.0% |
| 🤖 Android | 2 | 2.0% |
| 🍎 macOS | 1 | 1.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 97 | 96.0% |
| MaaS-Loader | 2 | 2.0% |
| APK-Sideloading | 2 | 2.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 55 | 54.5% |
| 2 | 🇺🇸 US | 9 | 8.9% |
| 3 | 🇳🇱 NL | 9 | 8.9% |
| 4 | 🇫🇷 FR | 9 | 8.9% |
| 5 | 🇨🇭 CH | 4 | 4.0% |
| 6 | 🌐 MY | 4 | 4.0% |
| 7 | 🇧🇷 BR | 3 | 3.0% |
| 8 | 🌐 TH | 3 | 3.0% |
| 9 | 🇯🇵 JP | 2 | 2.0% |
| 10 | 🇭🇺 HU | 1 | 1.0% |
| 11 | 🌐 DZ | 1 | 1.0% |
| 12 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 59 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 55 |
| Lateral Movement | 55 |
| Command and Control | 3 |
| Collection | 3 |
| Impact | 1 |

<details><summary>535a28791d4adc7549a9… – njrat | 🔴 KRITISCH 88.9/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>15b9b7518d80382d2790… – njrat | 🔴 KRITISCH 88.2/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>bfad7fc21795699165ac… – Mirai | 🔴 KRITISCH 84.1/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>5d3a41e1b61d80a50878… – Mirai | 🔴 KRITISCH 84.0/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>374bd7f872f4a44b1554… – Mirai | 🔴 KRITISCH 84.0/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [53f2e49076c044194b02…](https://bazaar.abuse.ch/sample/53f2e49076c044194b02fc0c2cb166179afea4aec76617bf5dfbd136900bc78c/)

- **Familie:** Mirai
- **Erkannt von:** 18 von 74 Engines (24.3%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Possible_MIRAI.SMLBRA52
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (18/74):**

| Engine | Erkannter Name |
|--------|----------------|
| Antiy-AVL | `Trojan[Backdoor]/Linux.Mirai` |
| Avira | `EXP/ELF.Mirai.W` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.Mirai.9829` |
| F-Secure | `Exploit.EXP/ELF.Mirai.W` |
| GData | `Linux.Trojan.Mirai.G` |
| Google | `Detected` |
| Ikarus | `Trojan.Linux.Mirai` |
| Kaspersky | `HEUR:Backdoor.Linux.Gafgyt.fz` |
| McAfeeD | `Trojan:Linux/Mirai.EQY` |
| SentinelOne | `Static AI - Malicious ELF` |
| Sophos | `Linux/DDoS-BI` |
| Tamiza | `ML:Linux/Generic.T5` |
| Tencent | `Backdoor.Linux.Mirai.ckh` |
| TrendMicro | `Possible_MIRAI.SMLBRA52` |
| TrendMicro-HouseCall | `Possible_MIRAI.SMLBRA52` |
| Varist | `E32/Mirai.DZ.gen!Eldorado` |
| ZoneAlarm | `Linux/DDoS-BI` |

### [f9bf7e9ab40e941440fe…](https://bazaar.abuse.ch/sample/f9bf7e9ab40e941440fe7ee54dd4a5ece856841c0384f7cc6c561e693ba4c745/)

- **Familie:** Prometei
- **Erkannt von:** 22 von 74 Engines (29.7%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Trojan.Linux.Prometei.12
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Trojan.Linux.Prometei.12`

**Erkennende Engines (22/74):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Trojan.Linux.Prometei.12` |
| Antiy-AVL | `Trojan[Backdoor]/Linux.Prometei` |
| Arcabit | `Trojan.Linux.Prometei.12` |
| BitDefender 🛡️ | `Trojan.Linux.Prometei.12` |
| CTX | `elf.trojan.prometei` |
| ClamAV | `Unix.Trojan.Prometei-10045451-0` |
| DrWeb | `Linux.BackDoor.Prometei.12` |
| ESET-NOD32 | `Linux/Prometei.B trojan` |
| Emsisoft | `Trojan.Linux.Prometei.12 (B)` |
| GData | `Trojan.Linux.Prometei.12` |
| Google | `Detected` |
| Ikarus | `Trojan.Linux.Prometei` |
| Kaspersky | `HEUR:Backdoor.Linux.Prometei.a` |
| MicroWorld-eScan | `Trojan.Linux.Prometei.12` |
| Microsoft 🛡️ | `Trojan:Linux/CoinMiner.MK!MTB` |
| Rising | `Backdoor.Prometei/Linux!1.DBE7 (CLASSIC)` |
| SentinelOne | `Static AI - Malicious ELF` |
| Tamiza | `Backdoor:Linux/Prometei.B` |
| Tencent | `Backdoor.Linux.Prometei.c` |
| VIPRE | `Trojan.Linux.Prometei.12` |
| Varist | `E64/Prometei.AD` |
| huorong | `Trojan/Prometei.c` |

### [3e3389e2ad0e43609d57…](https://bazaar.abuse.ch/sample/3e3389e2ad0e43609d57c91924e1f970edb62848b56a936865a43531ad1bdd69/)

- **Familie:** Mirai
- **Erkannt von:** 11 von 74 Engines (14.9%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Trojan.ELF.Mirai.4!c
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (11/74):**

| Engine | Erkannter Name |
|--------|----------------|
| Antiy-AVL | `Trojan[Backdoor]/Linux.Mirai` |
| ESET-NOD32 | `Linux/Mirai_AGen.AIJ trojan` |
| Google | `Detected` |
| Ikarus | `Backdoor.Linux.Mirai` |
| Lionic | `Trojan.ELF.Mirai.4!c` |
| McAfeeD | `Trojan:Linux/Mirai.ERC` |
| Microsoft 🛡️ | `Backdoor:Linux/Mirai.DA!MTB` |
| Rising | `Backdoor.Mirai/Linux!1.14F4B (CLASSIC)` |
| Sangfor | `Suspicious.Linux.Save.a` |
| Tamiza | `Backdoor:Linux/Gafgyt.B` |
| Varist | `E32/Mirai.AT.gen!Eldorado` |

### [a9a7b7c3c211332db3ef…](https://bazaar.abuse.ch/sample/a9a7b7c3c211332db3ef7d4c96e3525d9489b99b9393b5e220b896510ef122ff/)

- **Familie:** Mirai
- **Erkannt von:** 19 von 74 Engines (25.7%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:Mirai-SJ [Trj]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (19/74):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:Mirai-SJ [Trj]` |
| Antiy-AVL | `Trojan[Backdoor]/Linux.Mirai` |
| Avast | `ELF:Mirai-SJ [Trj]` |
| Avira | `TR/LINUX.Mirai.SJ` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.Mirai.10201` |
| ESET-NOD32 | `Linux/Mirai_AGen.AIH trojan` |
| Elastic | `Linux.Trojan.Mirai` |
| F-Secure | `Trojan.TR/LINUX.Mirai.SJ` |
| Google | `Detected` |
| Ikarus | `Backdoor.Linux.Mirai` |
| McAfeeD | `Trojan:Linux/Mirai.ERC` |
| Microsoft 🛡️ | `Trojan:Script/Wacatac.C!ml` |
| Rising | `Backdoor.Mirai/Linux!1.14F4B (CLASSIC)` |
| Sangfor | `Suspicious.Linux.Save.a` |
| SentinelOne | `Static AI - Malicious ELF` |
| Tamiza | `Backdoor:Linux/Gafgyt.B` |
| Varist | `E32/Mirai.DH.gen!Eldorado` |
| alibabacloud | `DDOS:Linux/Mirai` |

### [93ef52eef6e78c673491…](https://bazaar.abuse.ch/sample/93ef52eef6e78c673491e3decdf35a93371a8fdbcfe95815980eef4a64e80440/) ⭐ **WOCHEN-SAMPLE**

- **Familie:** njrat
- **Erkannt von:** 61 von 74 Engines (82.4%)
- **Erkennungsqualität:** ✅ GUT ERKANNT
- **Häufigster Name:** Gen:Heur.MSIL.Krypt.!cdmip!.2
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Gen:Heur.MSIL.Krypt.!cdmip!.2`

**Erkennende Engines (61/74):**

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
| ViRobot | `Trojan.Win.Z.Bladabindi.21504.EIT` |
| VirIT | `Trojan.Win32.MSIL_Heur.A` |
| Webroot | `W32.Malware.gen` |
| Zillya | `Trojan.Bladabindi.Win32.194814` |
| ZoneAlarm | `Troj/MSIL-TMU` |
| alibabacloud | `Trojan:MSIL/Bladabindi.HTZ2XJC` |
| huorong | `Trojan/MSIL.Agent.q` |


## Top Tags

- **elf** (62×)
- **Mirai** (50×)
- **Torii** (38×)
- **honeypot** (30×)
- **sh** (12×)
- **zip** (7×)
- **telnet** (7×)
- **exe** (5×)
- **cowrie** (5×)
- **ssh** (5×)
- **Prometei** (5×)
- **upx-dec** (4×)
- **upx** (4×)
- **arm** (4×)
- **jar** (3×)

## Änderungen – 24h-Vergleich

- ↑ **Mirai** +13 (42→55)
- ↓ **unbekannt** -14 (47→33)
- ↓ **Prometei** -1 (6→5)
- neu: **SilentNet** (3)
- ↑ **njrat** +1 (2→3)
- neu: **SVCStealer** (1)
- neu: **CatStorm** (1)
- weg: **Snowlight** (war 2)

## Änderungen – 7d-Vergleich

- ↑ **Mirai** +19 (36→55)
- ↓ **unbekannt** -15 (48→33)
- neu: **SilentNet** (3)
- ↑ **njrat** +2 (1→3)
- neu: **SVCStealer** (1)
- neu: **CatStorm** (1)
- weg: **Snowlight** (war 2)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 1.763 MB |
| σ Dateigröße | 5.382 MB |
| Ø Risiko-Score | 65.5/100 |
| Ø Klassifikations-Konfidenz | 70.9% |
| Samples mit VT | 5/101 |
| Samples mit MITRE | 59/101 |
| Eindeutige Familien | 7 |
| Eindeutige Tags | 59 |
| Unbekannte Familien | 19 (18.8%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 00:30 | [aafc26bfb6c1…](https://bazaar.abuse.ch/sample/aafc26bfb6c1ff5d73f8f1e5aab8ac3d9bc4bc1ddaa2699b33daefcf04f2d6f5/) | `macho` | unbekannt | 75.1 | – | – | 🇺🇸US |
| 00:27 | [73dfc21d4466…](https://bazaar.abuse.ch/sample/73dfc21d446608c769d37c1f59b53e3ec8ff81efc4f569353551b27d4ddd909e/) | `zip` | unbekannt | 32.7 | – | – | 🇩🇪DE |
| 00:25 | [dc7879fd5ff2…](https://bazaar.abuse.ch/sample/dc7879fd5ff21c0a459798911925fb16b46180311c711d90aa3d4ae99667c973/) | `exe` | unbekannt | 39.0 | – | – | 🇺🇸US |
| 00:22 | [575af26fb2b7…](https://bazaar.abuse.ch/sample/575af26fb2b7b6cd148189ef0524ad7e6bc6ea77a1a5a85350fae43b6ce24d67/) | `zip` | unbekannt | 32.6 | – | – | 🌐CH |
| 00:21 | [2354b1a28aab…](https://bazaar.abuse.ch/sample/2354b1a28aab3e9bd835ee01e09cc5d96ae4edc6a91fbd62375e6340b9edd553/) | `jar` | SilentNet | 32.6 | – | – | 🇧🇷BR |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 29.12.2026 00:31 UTC*