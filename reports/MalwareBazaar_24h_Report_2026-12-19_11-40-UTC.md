# MalwareBazaar – 19.12.2026 11:40 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `9052573ef6bc5a1d9b49…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **30** |
| Höchster Score | **96.5/100** – b718ac75e1aad0a8… |
| Häufigste Familie | **unbekannt** (68x) |
| Häufigster Typ | **elf** (37x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 5 Samples |
| MITRE gemappt | 13 Samples |
| Ø Dateigröße | 3.75 MB (σ=8.38) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 37 | 36.6%  ███████ |
| `exe` | 36 | 35.6%  ███████ |
| `js` | 7 | 6.9%  █ |
| `apk` | 5 | 5.0%   |
| `sh` | 4 | 4.0%   |
| `zip` | 4 | 4.0%   |
| `xls` | 2 | 2.0%   |
| `pl` | 1 | 1.0%   |
| `vbs` | 1 | 1.0%   |
| `ps1` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 68 | 67.3% |
| 2 | Mirai | 11 | 10.9% |
| 3 | PureLogsStealer | 5 | 5.0% |
| 4 | ValleyRAT | 3 | 3.0% |
| 5 | Gh0stRAT | 2 | 2.0% |
| 6 | Vidar | 2 | 2.0% |
| 7 | Adware.OfferCore | 1 | 1.0% |
| 8 | Trojan.GenericKD.82122687 | 1 | 1.0% |
| 9 | Graftor | 1 | 1.0% |
| 10 | Prometei | 1 | 1.0% |
| 11 | CoinMiner | 1 | 1.0% |
| 12 | Ransomware.WannaCry | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Windows-Malware | 26 | 25.7% | 35% |
| Linux-Malware | 26 | 25.7% | 45% |
| Botnet/IoT | 11 | 10.9% | 95% |
| RAT | 9 | 8.9% | 75% |
| Andere / Unbekannt | 8 | 7.9% | 20% |
| Infostealer | 7 | 6.9% | 81% |
| Skript/Dropper | 4 | 4.0% | 35% |
| Trojaner | 3 | 3.0% | 65% |
| Maldoc | 2 | 2.0% | 35% |
| Backdoor | 2 | 2.0% | 95% |
| Cryptominer | 1 | 1.0% | 75% |
| Ransomware | 1 | 1.0% | 95% |
| Loader | 1 | 1.0% | 75% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 30 | 29.7% |
| 🟠 HOCH | 5 | 5.0% |
| 🟡 MITTEL | 58 | 57.4% |
| 🟢 NIEDRIG | 8 | 7.9% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [b718ac75e1aad0…](https://bazaar.abuse.ch/sample/b718ac75e1aad0a81f608f1ef47bac25b58f47511d630de5833f8a561e8b5890/) | Ransomware.WannaCry | Ransomware | **96.5** | 🔴 KRITISCH | – | – | ? |
| [0edebb9868473f…](https://bazaar.abuse.ch/sample/0edebb9868473fc8a0ff4b1f07ba8cf7fbd75ddb5e01118b030b038411b96c0b/) | Gh0stRAT | Backdoor | **90.9** | 🔴 KRITISCH | – | – | ? |
| [72a7f80642fdb9…](https://bazaar.abuse.ch/sample/72a7f80642fdb96b8633869749f1d6c16fa5affc1916f8c8abcacf97b8cf9154/) | Gh0stRAT | Backdoor | **90.9** | 🔴 KRITISCH | – | – | ? |
| [da2cf5ab25a6f2…](https://bazaar.abuse.ch/sample/da2cf5ab25a6f2bdf826dad62bb7d8632c3694218cbb5ea27cebb0ee1e1866a5/) | Vidar | Infostealer | **88.3** | 🔴 KRITISCH | – | – | ? |
| [0d27b26f86f734…](https://bazaar.abuse.ch/sample/0d27b26f86f734cf9e6d816a9099f94cfd2f87a08b1e960be18f4b7ba7e82285/) | Vidar | Infostealer | **88.3** | 🔴 KRITISCH | – | – | ? |
| [4678a1cb38257a…](https://bazaar.abuse.ch/sample/4678a1cb38257a85f1d9e3d27a0b7af06206b361c5400b05a695bcc8bf3ecb23/) | Mirai | Botnet/IoT | **84.5** | 🔴 KRITISCH | – | – | ? |
| [886c6718538265…](https://bazaar.abuse.ch/sample/886c671853826566aace056dc8eb872ed165d89111969897fac6401c1a83a6d8/) | Mirai | Botnet/IoT | **84.0** | 🔴 KRITISCH | – | – | ? |
| [25dfdb8c578032…](https://bazaar.abuse.ch/sample/25dfdb8c578032abd2cf92facc30656e17d53ed772928f21463a070858476bd7/) | Mirai | Botnet/IoT | **84.0** | 🔴 KRITISCH | – | – | ? |
| [757942a97f6d3a…](https://bazaar.abuse.ch/sample/757942a97f6d3aae167527cca7070c3ee8e6431b7a2f03b5ea5718288e906fce/) | Mirai | Botnet/IoT | **84.0** | 🔴 KRITISCH | – | – | ? |
| [a227c882193741…](https://bazaar.abuse.ch/sample/a227c8821937413ddca07ff1bd9f6aa7c537fbd8c5812d192607bce809a0f480/) | Mirai | Botnet/IoT | **84.0** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.0% Erkennungsrate (6784/8375 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.0% | 6784/8375 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.5% | 6487/8375 |
| 6 | Kaspersky | 75.1% | 6290/8374 |
| 7 | Ad-Aware | 75.0% | 3/4 |
| 8 | Google | 71.2% | 5964/8371 |
| 9 | Rising | 68.6% | 5747/8375 |
| 10 | Varist | 66.1% | 5532/8370 |
| 11 | Tencent | 65.2% | 5313/8149 |
| 12 | Avast | 64.7% | 5418/8371 |
| 13 | AVG | 64.7% | 5418/8370 |
| 14 | Tamiza | 62.2% | 51/82 |
| 15 | huorong | 61.2% | 5116/8366 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 43 | 42.6% |
| 🪟 Windows | 40 | 39.6% |
| ❓ Unbekannt | 9 | 8.9% |
| 🤖 Android | 5 | 5.0% |
| 📦 Archiv | 2 | 2.0% |
| 📄 Dokument | 2 | 2.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 85 | 84.2% |
| Drive-By / Exploit-Kit | 7 | 6.9% |
| APK-Sideloading | 5 | 5.0% |
| Phishing / E-Mail-Anhang | 2 | 2.0% |
| Exploit / N-Day | 1 | 1.0% |
| Trojanisierte Software | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇫🇷 FR | 42 | 41.6% |
| 2 | 🇩🇪 DE | 26 | 25.7% |
| 3 | 🇺🇸 US | 15 | 14.9% |
| 4 | 🇳🇱 NL | 13 | 12.9% |
| 5 | 🇨🇭 CH | 2 | 2.0% |
| 6 | 🇨🇦 CA | 1 | 1.0% |
| 7 | 🌐 LT | 1 | 1.0% |
| 8 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 13 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 11 |
| Lateral Movement | 11 |
| Credential Access | 2 |
| Collection | 2 |
| Exfiltration | 2 |

<details><summary>da2cf5ab25a6f2bdf826… – Vidar | 🔴 KRITISCH 88.3/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Credential Access | [T1555](https://attack.mitre.org/techniques/T1555/) | Credentials from Password Stores |
| Collection | [T1005](https://attack.mitre.org/techniques/T1005/) | Data from Local System |
| Exfiltration | [T1041](https://attack.mitre.org/techniques/T1041/) | Exfiltration Over C2 Channel |

</details>
<details><summary>0d27b26f86f734cf9e6d… – Vidar | 🔴 KRITISCH 88.3/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Credential Access | [T1555](https://attack.mitre.org/techniques/T1555/) | Credentials from Password Stores |
| Collection | [T1005](https://attack.mitre.org/techniques/T1005/) | Data from Local System |
| Exfiltration | [T1041](https://attack.mitre.org/techniques/T1041/) | Exfiltration Over C2 Channel |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [f8f36e22a4e647e284f8…](https://bazaar.abuse.ch/sample/f8f36e22a4e647e284f8de20fb519b7bd7f9b0c61080ea0dbb8d8e725d6251a9/)

- **Familie:** Trojan.GenericKD.82122687
- **Erkannt von:** 54 von 73 Engines (74.0%)
- **Erkennungsqualität:** ✅ GUT ERKANNT
- **Häufigster Name:** Trojan.GenericKD.82122687
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Trojan.GenericKD.82122687`

**Erkennende Engines (54/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Trojan.GenericKD.82122687` |
| APEX | `Malicious` |
| AVG | `Win32:ValleyRat-A [Rat]` |
| AhnLab-V3 | `Backdoor/Win.ValleyRAT.C5973304` |
| Antiy-AVL | `Trojan[Backdoor]/Win64.ValleyRAT` |
| Arcabit | `Trojan.Generic.D4E517BF` |
| Avast | `Win32:ValleyRat-A [Rat]` |
| Avira | `TR/W32.ValleyRat.A` |
| BitDefender 🛡️ | `Trojan.GenericKD.82122687` |
| CAT-QuickHeal | `Trojan.Valleyrat` |
| CTX | `exe.trojan.generic` |
| ClamAV | `Win.Malware.Lpvpk-10033630-0` |
| CrowdStrike | `win/malicious_confidence_100% (W)` |
| Cylance | `Unsafe` |
| Cynet | `Malicious (score: 100)` |
| ESET-NOD32 | `Win64/Valley.I trojan` |
| Elastic | `Windows.Generic.Threat` |
| Emsisoft | `Trojan.GenericKD.82122687 (B)` |
| F-Secure | `Trojan.TR/W32.ValleyRat.A` |
| Fortinet | `W64/Valley.I!tr` |
| GData | `Trojan.GenericKD.82122687` |
| Google | `Detected` |
| Gridinsoft | `Trojan.Win64.Downloader.sa` |
| Ikarus | `Trojan.Win64.Valley` |
| K7AntiVirus | `Backdoor ( 006de2d41 )` |
| K7GW | `Backdoor ( 006de2d41 )` |
| Kaspersky | `HEUR:Trojan.Win64.Generic` |
| Lionic | `Trojan.Win32.ValleyRAT.4!c` |
| Malwarebytes | `Malware.AI.105676307` |
| MaxSecure | `Trojan.W64.231026.ValleyRAT.YR` |
| McAfeeD | `Trojan:Win/Malex.EAG` |
| MicroWorld-eScan | `Trojan.GenericKD.82122687` |
| Microsoft 🛡️ | `Backdoor:Win64/ValleyRAT.GMH!MTB` |
| Paloalto | `generic.ml` |
| Panda | `Trj/GdSda.A` |
| Rising | `Backdoor.SilverFox!1.147F3 (CLASSIC)` |
| Sangfor | `Trojan.Win32.Save.a` |
| SentinelOne | `Static AI - Malicious PE` |
| Skyhigh | `BehavesLike.Win64.Injector.th` |
| Sophos | `Mal/Generic-S` |
| Symantec | `ML.Attribute.HighConfidence` |
| Tamiza | `Backdoor:Win64/ValleyRAT.A` |
| Tencent | `Backdoor.Win64.Downloader_l.16001292` |
| Trapmine | `suspicious.low.ml.score` |
| TrellixENS | `Artemis!1903E2FC1010` |
| TrendMicro | `Backdoor.Win64.VALLEYRAT.USBLKB26` |
| TrendMicro-HouseCall | `Backdoor.Win64.VALLEYRAT.USBLKB26` |
| VBA32 | `TrojanPSW.Win64.GenericStealer` |
| VIPRE | `Trojan.GenericKD.82122687` |
| Varist | `W64/ABTrojan.PRON-6783` |
| ViRobot | `Trojan.Win.Z.Valley.1405952` |
| Zillya | `Trojan.Valley.Win64.1183` |
| alibabacloud | `Backdoor:Win/Valley.I` |
| huorong | `Backdoor/Lotok.rr` |

### [b31fc4192036137269e3…](https://bazaar.abuse.ch/sample/b31fc4192036137269e32868e057b377e21123b76bed57bc5bca9b2af0070a65/)

- **Familie:** Graftor
- **Erkannt von:** 53 von 75 Engines (70.7%)
- **Erkennungsqualität:** ✅ GUT ERKANNT
- **Häufigster Name:** Gen:Variant.Graftor.929181
- **VT-Reputation:** 0
- **Microsoft Defender:** ✓ **JA** – `Gen:Variant.Graftor.929181`

**Erkennende Engines (53/75):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Gen:Variant.Graftor.929181` |
| APEX | `Malicious` |
| AVG | `Win32:MalwareX-gen [Misc]` |
| AhnLab-V3 | `Malware/Win32.RL_Generic.R358343` |
| Antiy-AVL | `Trojan/Win32.Jobutyve` |
| Arcabit | `Trojan.Graftor.DE2D9D` |
| Avast | `Win32:MalwareX-gen [Misc]` |
| Avira | `TR/W32.Agent` |
| BitDefender 🛡️ | `Gen:Variant.Graftor.929181` |
| Bkav | `W32.Malware.1831008E` |
| CAT-QuickHeal | `Trojan.TnegaRI.S21069606` |
| CTX | `exe.unknown.graftor` |
| CrowdStrike | `win/malicious_confidence_100% (W)` |
| Cylance | `Unsafe` |
| Cynet | `Malicious (score: 100)` |
| DeepInstinct | `MALICIOUS` |
| ESET-NOD32 | `Win32/Kryptik.HPEN trojan` |
| Elastic | `malicious (high confidence)` |
| Emsisoft | `Gen:Variant.Graftor.929181 (B)` |
| F-Secure | `Trojan.TR/W32.Agent` |
| Fortinet | `W32/Kryptik.HHVP!tr` |
| GData | `Gen:Variant.Graftor.929181` |
| Google | `Detected` |
| Ikarus | `Trojan.Win32.Crypt` |
| Jiangmin | `Trojan.Generic.gmubn` |
| K7AntiVirus | `Riskware ( 0040eff71 )` |
| K7GW | `Riskware ( 0040eff71 )` |
| Kaspersky | `HEUR:Trojan-Downloader.Win32.Sheloader.gen` |
| Kingsoft | `malware.kb.a.980` |
| MaxSecure | `Trojan.Malware.300983.susgen` |
| McAfeeD | `Real Protect-LS!E1FA006E3E6E` |
| MicroWorld-eScan | `Gen:Variant.Graftor.929181` |
| Microsoft 🛡️ | `Trojan:Win32/Tnega.MT!MTB` |
| NANO-Antivirus | `Trojan.Win32.Kryptik.idnmnn` |
| Panda | `Trj/CI.A` |
| Rising | `Trojan.Kryptik!1.CFC5 (CLASSIC)` |
| Sangfor | `Suspicious.Win32.Save.a` |
| SentinelOne | `Static AI - Suspicious PE` |
| Skyhigh | `GenericRXTD-ZO!E1FA006E3E6E` |
| Sophos | `ATK/TurtleLd-D` |
| Symantec | `ML.Attribute.HighConfidence` |
| Tencent | `Malware.Win32.Gencirc.10bba2dc` |
| Trapmine | `suspicious.low.ml.score` |
| TrellixENS | `GenericRXTD-ZO!E1FA006E3E6E` |
| TrendMicro | `TROJ_GEN.R011C0DJN26` |
| TrendMicro-HouseCall | `TROJ_GEN.R011C0DJN26` |
| VBA32 | `Trojan.Cometer` |
| VIPRE | `Gen:Variant.Graftor.929181` |
| Varist | `W32/Kryptik.CSF.gen!Eldorado` |
| Webroot | `W32.Trojan.Gen` |
| Yandex | `Trojan.Cometer!ZbpwHg27WaM` |
| ZoneAlarm | `ATK/TurtleLd-D` |
| huorong | `TrojanDropper/Agent.in` |

### [d54199fc9bd28b98b705…](https://bazaar.abuse.ch/sample/d54199fc9bd28b98b705c4a76e2708c0241bd5b5d4e050de278de7673fbc104a/)

- **Familie:** SeroRAT
- **Erkannt von:** 22 von 73 Engines (30.1%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Gen:Variant.Cerbu.296167
- **VT-Reputation:** 0
- **Microsoft Defender:** ✓ **JA** – `Gen:Variant.Cerbu.296167`

**Erkennende Engines (22/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Gen:Variant.Cerbu.296167` |
| AVG | `Win32:SeroRAT-A [Rat]` |
| Arcabit | `Trojan.Cerbu.D484E7` |
| Avast | `Win32:SeroRAT-A [Rat]` |
| Avira | `TR/W32.SeroRAT.A` |
| BitDefender 🛡️ | `Gen:Variant.Cerbu.296167` |
| CTX | `exe.unknown.cerbu` |
| Elastic | `Windows.Hacktool.EDRrecon` |
| Emsisoft | `Gen:Variant.Cerbu.296167 (B)` |
| F-Secure | `Trojan.TR/W32.SeroRAT.A` |
| GData | `Gen:Variant.Cerbu.296167` |
| Google | `Detected` |
| Ikarus | `Trojan.Win32.Atorea` |
| Kaspersky | `HEUR:Backdoor.Win64.Sero.gen` |
| MaxSecure | `Trojan.W64.011026.SeroRAT.YR` |
| McAfeeD | `Trojan:Win/GenericY.JLZ` |
| MicroWorld-eScan | `Gen:Variant.Cerbu.296167` |
| Rising | `Trojan.DllHijack!1.14935 (CLASSIC)` |
| SentinelOne | `Static AI - Malicious PE` |
| Tamiza | `ML:Win64/Generic.T5` |
| Trapmine | `malicious.moderate.ml.score` |
| VIPRE | `Gen:Variant.Cerbu.296167` |

### [d21cea7de4e34e18e729…](https://bazaar.abuse.ch/sample/d21cea7de4e34e18e729dde47d1b043f5731ac1e3c49ae74cedb0a5c3f2f4bfe/)

- **Familie:** Yogi
- **Erkannt von:** 40 von 73 Engines (54.8%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Gen:Variant.Yogi.162897
- **VT-Reputation:** 0
- **Microsoft Defender:** ✓ **JA** – `Gen:Variant.Yogi.162897`

**Erkennende Engines (40/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Gen:Variant.Zusy.621836` |
| APEX | `Malicious` |
| AVG | `Other:Malware-gen [Trj]` |
| Arcabit | `Trojan.Yogi.D27C51 [many]` |
| Avast | `Other:Malware-gen [Trj]` |
| Avira | `TR/W32.Malware` |
| BitDefender 🛡️ | `Gen:Variant.Yogi.162897` |
| CTX | `exe.unknown.generic` |
| Cynet | `Malicious (score: 99)` |
| DeepInstinct | `MALICIOUS` |
| ESET-NOD32 | `Win32/TrojanDropper.Agent.TGF trojan` |
| Elastic | `malicious (high confidence)` |
| Emsisoft | `Gen:Variant.Yogi.162897 (B)` |
| F-Secure | `Trojan.TR/W32.Malware` |
| Fortinet | `W32/MALD2.4284!tr` |
| GData | `Gen:Variant.Yogi.162897` |
| Google | `Detected` |
| Gridinsoft | `Trojan.Win32.Agent.sa` |
| K7AntiVirus | `Trojan ( 006e87b31 )` |
| K7GW | `Trojan ( 006e87b31 )` |
| Kaspersky | `Trojan-Downloader.Win32.Agent.xyfdtw` |
| Lionic | `Virus.Win32.Renamer.lnrL` |
| MaxSecure | `Trojan.Malware.739399284.susgen` |
| McAfeeD | `ti!D21CEA7DE4E3` |
| MicroWorld-eScan | `Gen:Variant.Yogi.162897` |
| Microsoft 🛡️ | `Trojan:Win32/Wacatac.B!ml` |
| Paloalto | `generic.ml` |
| Rising | `Dropper.Agent!8.2F (CLOUD)` |
| Sangfor | `Suspicious.Win32.Save.pkr` |
| Sophos | `Mal/Generic-S` |
| Symantec | `Trojan.Gen.MBT` |
| Tencent | `Malware.Win32.Gencirc.11e90197` |
| Trapmine | `malicious.moderate.ml.score` |
| TrellixENS | `Artemis!0BB88ABC0664` |
| TrendMicro | `Trojan.Win32.WACATAC.USBLLG26` |
| TrendMicro-HouseCall | `Trojan.Win32.WACATAC.USBLLG26` |
| VBA32 | `Backdoor.Win32.BronzeUnion` |
| VIPRE | `Gen:Variant.Yogi.162897` |
| Varist | `W32/ABTrojan.YKZW-7701` |
| alibabacloud | `Trojan[dropper]:Win/Wacatac.B9nj` |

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

- **elf** (37×)
- **exe** (35×)
- **honeypot** (29×)
- **Mirai** (11×)
- **upx-dec** (11×)
- **upx** (11×)
- **arm** (10×)
- **Torii** (9×)
- **js** (7×)
- **PureLogsStealer** (5×)
- **apk** (5×)
- **TAJAPPS** (5×)
- **mips** (4×)
- **telnet** (4×)
- **RatHat** (4×)

## Änderungen – 24h-Vergleich

- ↑ **unbekannt** +26 (42→68)
- ↓ **Mirai** -11 (22→11)
- neu: **PureLogsStealer** (5)
- neu: **ValleyRAT** (3)
- neu: **Gh0stRAT** (2)
- neu: **Vidar** (2)
- neu: **Adware.OfferCore** (1)
- neu: **Trojan.GenericKD.82122687** (1)
- neu: **Graftor** (1)
- ↓ **Prometei** -5 (6→1)
- weg: **VisionBot** (war 10)
- weg: **WARDENStealer** (war 2)
- weg: **njrat** (war 2)
- weg: **Snowlight** (war 5)

## Änderungen – 7d-Vergleich

- ↑ **unbekannt** +16 (52→68)
- ↓ **Mirai** -12 (23→11)
- neu: **PureLogsStealer** (5)
- neu: **ValleyRAT** (3)
- neu: **Gh0stRAT** (2)
- neu: **Vidar** (2)
- neu: **Adware.OfferCore** (1)
- neu: **Trojan.GenericKD.82122687** (1)
- neu: **Graftor** (1)
- ↓ **Prometei** -4 (5→1)
- weg: **VisionBot** (war 10)
- weg: **Snowlight** (war 2)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 3.748 MB |
| σ Dateigröße | 8.385 MB |
| Ø Risiko-Score | 53.1/100 |
| Ø Klassifikations-Konfidenz | 53.1% |
| Samples mit VT | 5/101 |
| Samples mit MITRE | 13/101 |
| Eindeutige Familien | 16 |
| Eindeutige Tags | 45 |
| Unbekannte Familien | 8 (7.9%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 11:33 | [4678a1cb3825…](https://bazaar.abuse.ch/sample/4678a1cb38257a85f1d9e3d27a0b7af06206b361c5400b05a695bcc8bf3ecb23/) | `elf` | Mirai | 84.5 | – | – | 🌐CA |
| 11:31 | [43249fd80f62…](https://bazaar.abuse.ch/sample/43249fd80f629fec5c65e41d41ec98397d310a22339537cfe7807d48018388f8/) | `exe` | Adware.OfferCore | 39.0 | – | – | 🇺🇸US |
| 11:27 | [3c5299d55f2c…](https://bazaar.abuse.ch/sample/3c5299d55f2c71ad8b7609b0d7b8ca3cace37ec83773322e0748e41b1da9faf8/) | `exe` | unbekannt | 38.9 | – | – | 🇫🇷FR |
| 11:27 | [f6936541b6b6…](https://bazaar.abuse.ch/sample/f6936541b6b6bc08d3e042444c4e63f8b3df4ac90f2b6b74b38249a75228549a/) | `exe` | unbekannt | 38.9 | – | – | 🇫🇷FR |
| 11:26 | [f8f36e22a4e6…](https://bazaar.abuse.ch/sample/f8f36e22a4e647e284f8de20fb519b7bd7f9b0c61080ea0dbb8d8e725d6251a9/) | `exe` | Trojan.GenericKD.82122 | 66.6 | 74.0% | ✅ GUT ERKANNT | 🇫🇷FR |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 19.12.2026 11:40 UTC*