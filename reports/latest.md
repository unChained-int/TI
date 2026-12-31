# MalwareBazaar – 31.12.2026 19:46 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `0cedfa83d196e95c42e7…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **78** |
| Höchster Score | **89.3/100** – f5453729d318b2d5… |
| Häufigste Familie | **unbekannt** (51x) |
| Häufigster Typ | **elf** (48x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 3 Samples |
| MITRE gemappt | 55 Samples |
| Ø Dateigröße | 12.22 MB (σ=22.70) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 48 | 47.5%  █████████ |
| `apk` | 30 | 29.7%  █████ |
| `exe` | 17 | 16.8%  ███ |
| `sh` | 3 | 3.0%   |
| `doc` | 1 | 1.0%   |
| `zip` | 1 | 1.0%   |
| `msi` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 51 | 50.5% |
| 2 | Mirai | 43 | 42.6% |
| 3 | njrat | 5 | 5.0% |
| 4 | RemusStealer | 1 | 1.0% |
| 5 | RevStealer | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Botnet/IoT | 43 | 42.6% | 95% |
| RAT | 35 | 34.7% | 78% |
| Windows-Malware | 11 | 10.9% | 35% |
| Linux-Malware | 5 | 5.0% | 45% |
| Andere / Unbekannt | 3 | 3.0% | 20% |
| Infostealer | 2 | 2.0% | 75% |
| Maldoc | 1 | 1.0% | 35% |
| Cryptominer | 1 | 1.0% | 75% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 78 | 77.2% |
| 🟠 HOCH | 3 | 3.0% |
| 🟡 MITTEL | 17 | 16.8% |
| 🟢 NIEDRIG | 3 | 3.0% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [f5453729d318b2…](https://bazaar.abuse.ch/sample/f5453729d318b2d5091342f2180f12a623f2192be71378618309c466650c95d4/) | njrat | RAT | **89.3** | 🔴 KRITISCH | – | – | ? |
| [ad01ebd512744a…](https://bazaar.abuse.ch/sample/ad01ebd512744a74d99cc0a987be797781edf3b71c8b394ab8fc941f718587bf/) | njrat | RAT | **89.0** | 🔴 KRITISCH | – | – | ? |
| [5819137a2f719b…](https://bazaar.abuse.ch/sample/5819137a2f719b101faaf9f36313f14a63a7246a39555cbe6896c9e16874baae/) | njrat | RAT | **88.8** | 🔴 KRITISCH | – | – | ? |
| [4debac4c0f7bbf…](https://bazaar.abuse.ch/sample/4debac4c0f7bbf38054f631cd4a9c651493e349c777c08b94ba9a8ea25a76af4/) | Mirai | Botnet/IoT | **84.5** | 🔴 KRITISCH | – | – | ? |
| [a294bfe07a9bd7…](https://bazaar.abuse.ch/sample/a294bfe07a9bd7992fed96e4ef4de42d0c127eea3d550ad7ec436f7d170ee866/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [0aeca6cb680b12…](https://bazaar.abuse.ch/sample/0aeca6cb680b1216ecd874118d690ffd66651c7d156c67e7826aaa62f13e659c/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [1921d1f6c9748d…](https://bazaar.abuse.ch/sample/1921d1f6c9748df007b7a96af91f6817334a7edf5be1306ff83cc4306095ad6e/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [3d0978c3561cbc…](https://bazaar.abuse.ch/sample/3d0978c3561cbcce5c056b6d727db0bea2c7fefb229007e17f1bd71e724dbe1b/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [b02509757a5324…](https://bazaar.abuse.ch/sample/b02509757a532450971efe9765c686d19f2604fe7b6fa259ceb883757c2458c9/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [e4cb791751d6fd…](https://bazaar.abuse.ch/sample/e4cb791751d6fdf2a682c8d43255681ea490fa18040496bc89c187a145fd4113/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 80.9% Erkennungsrate (6925/8556 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 80.9% | 6925/8556 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.4% | 6620/8556 |
| 6 | Ad-Aware | 75.0% | 3/4 |
| 7 | Kaspersky | 74.6% | 6386/8555 |
| 8 | Google | 71.3% | 6098/8552 |
| 9 | Tamiza | 69.1% | 177/256 |
| 10 | Rising | 68.6% | 5868/8556 |
| 11 | Varist | 65.9% | 5636/8551 |
| 12 | Tencent | 64.9% | 5407/8330 |
| 13 | Avast | 64.7% | 5531/8552 |
| 14 | AVG | 64.7% | 5531/8551 |
| 15 | huorong | 61.2% | 5227/8547 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 52 | 51.5% |
| 🤖 Android | 30 | 29.7% |
| 🪟 Windows | 18 | 17.8% |
| 📄 Dokument | 1 | 1.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 68 | 67.3% |
| APK-Sideloading | 30 | 29.7% |
| Trojanisierte Software | 2 | 2.0% |
| Phishing / E-Mail-Anhang | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇺🇸 US | 45 | 44.6% |
| 2 | 🇩🇪 DE | 37 | 36.6% |
| 3 | 🇨🇭 CH | 7 | 6.9% |
| 4 | 🇳🇱 NL | 5 | 5.0% |
| 5 | 🇭🇺 HU | 3 | 3.0% |
| 6 | 🇧🇷 BR | 1 | 1.0% |
| 7 | 🇬🇧 GB | 1 | 1.0% |
| 8 | 🇫🇷 FR | 1 | 1.0% |
| 9 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 55 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 43 |
| Lateral Movement | 43 |
| Collection | 11 |
| Credential Access | 6 |
| Exfiltration | 6 |
| Command and Control | 5 |
| Impact | 1 |

<details><summary>f5453729d318b2d50913… – njrat | 🔴 KRITISCH 89.3/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>ad01ebd512744a74d99c… – njrat | 🔴 KRITISCH 89.0/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>5819137a2f719b101faa… – njrat | 🔴 KRITISCH 88.8/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>4debac4c0f7bbf38054f… – Mirai | 🔴 KRITISCH 84.5/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>a294bfe07a9bd7992fed… – Mirai | 🔴 KRITISCH 84.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [a4860f53e2f8cabd4124…](https://bazaar.abuse.ch/sample/a4860f53e2f8cabd41248b56342c504e25ec190ca7a6c4b6435851c4967aaebd/)

- **Familie:** njrat
- **Erkannt von:** 53 von 74 Engines (71.6%)
- **Erkennungsqualität:** ✅ GUT ERKANNT
- **Häufigster Name:** Gen:Heur.MSIL.Krypt.!cdmip!.2
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Gen:Heur.MSIL.Krypt.!cdmip!.2`

**Erkennende Engines (53/74):**

| Engine | Erkannter Name |
|--------|----------------|
| APEX | `Malicious` |
| AVG | `Win32:MalwareX-gen [Klg]` |
| AhnLab-V3 | `Malware/Gen.RL_Reputation.C4341029` |
| Antiy-AVL | `Trojan/MSIL.Bladabindi` |
| Arcabit | `Trojan.MSIL.Krypt.!cdmip!.2` |
| Avast | `Win32:MalwareX-gen [Klg]` |
| Avira | `TR/Dropper.Gen` |
| BitDefender 🛡️ | `Gen:Heur.MSIL.Krypt.!cdmip!.2` |
| Bkav | `W32.Malware.9A7485D2` |
| CAT-QuickHeal | `Trojan.MsilFC.S26036257` |
| CTX | `exe.unknown.msil` |
| ClamAV | `Win.Packed.njRAT-7445143-0` |
| CrowdStrike | `win/malicious_confidence_100% (D)` |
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
| Panda | `Trj/GdSda.A` |
| Rising | `Backdoor.njRAT!1.9E49 (CLASSIC)` |
| SUPERAntiSpyware | `Trojan.Agent/Generic` |
| Sangfor | `Trojan.Win32.Save.a` |
| SentinelOne | `Static AI - Malicious PE` |
| Skyhigh | `GenericRXKJ-UU!643AA26E478D` |
| Sophos | `Troj/MSIL-TMU` |
| Symantec | `ML.Attribute.HighConfidence` |
| Tamiza | `Backdoor:MSIL/NjRAT.A` |
| Tencent | `Trojan.Msil.Bladabindi.16009413` |
| Trapmine | `malicious.moderate.ml.score` |
| TrellixENS | `GenericRXKJ-UU!643AA26E478D` |
| TrendMicro-HouseCall | `Trojan.Win32.VSX.PE04CAV` |
| VBA32 | `Trojan.MSIL.Bladabindi.Heur` |
| VIPRE | `Gen:Heur.MSIL.Krypt.!cdmip!.2` |
| Varist | `W32/Bladabindi.HK.gen!Eldorado` |
| VirIT | `Trojan.Win32.MSIL_Heur.A` |
| ZoneAlarm | `Troj/MSIL-TMU` |
| huorong | `Trojan/MSIL.Agent.q` |

### [8225a89ff822fc1f4f9b…](https://bazaar.abuse.ch/sample/8225a89ff822fc1f4f9b1e4c865168a554d7913308ba452dfbbea95e43cff2e6/)

- **Familie:** njrat
- **Erkannt von:** 53 von 74 Engines (71.6%)
- **Erkennungsqualität:** ✅ GUT ERKANNT
- **Häufigster Name:** Gen:Heur.MSIL.Krypt.!cdmip!.2
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Gen:Heur.MSIL.Krypt.!cdmip!.2`

**Erkennende Engines (53/74):**

| Engine | Erkannter Name |
|--------|----------------|
| APEX | `Malicious` |
| AVG | `Win32:MalwareX-gen [Klg]` |
| AhnLab-V3 | `Malware/Gen.RL_Reputation.C4341029` |
| Antiy-AVL | `Trojan/MSIL.Bladabindi` |
| Arcabit | `Trojan.MSIL.Krypt.!cdmip!.2` |
| Avast | `Win32:MalwareX-gen [Klg]` |
| Avira | `TR/Dropper.Gen` |
| BitDefender 🛡️ | `Gen:Heur.MSIL.Krypt.!cdmip!.2` |
| Bkav | `W32.Malware.21C918D9` |
| CAT-QuickHeal | `Trojan.MsilFC.S26036257` |
| CTX | `exe.unknown.msil` |
| ClamAV | `Win.Packed.njRAT-7445143-0` |
| CrowdStrike | `win/malicious_confidence_100% (D)` |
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
| Panda | `Trj/GdSda.A` |
| Rising | `Backdoor.njRAT!1.9E49 (CLASSIC)` |
| SUPERAntiSpyware | `Trojan.Agent/Generic` |
| Sangfor | `Trojan.Win32.Save.a` |
| SentinelOne | `Static AI - Malicious PE` |
| Skyhigh | `GenericRXKJ-UU!1D8897AB1271` |
| Sophos | `Troj/MSIL-TMU` |
| Symantec | `ML.Attribute.HighConfidence` |
| Tamiza | `Backdoor:MSIL/NjRAT.A` |
| Tencent | `Trojan.Msil.Bladabindi.16009413` |
| Trapmine | `malicious.moderate.ml.score` |
| TrellixENS | `GenericRXKJ-UU!1D8897AB1271` |
| TrendMicro-HouseCall | `Trojan.Win32.VSX.PE04CAV` |
| VBA32 | `Trojan.MSIL.Bladabindi.Heur` |
| VIPRE | `Gen:Heur.MSIL.Krypt.!cdmip!.2` |
| Varist | `W32/Bladabindi.HK.gen!Eldorado` |
| VirIT | `Trojan.Win32.MSIL_Heur.A` |
| ZoneAlarm | `Troj/MSIL-TMU` |
| huorong | `Trojan/MSIL.Agent.q` |

### [0cedfa83d196e95c42e7…](https://bazaar.abuse.ch/sample/0cedfa83d196e95c42e73855e847d3f890937b06690ebaee3ea26c7c65b05c1c/) ⭐ **WOCHEN-SAMPLE**

- **Familie:** RevStealer
- **Erkannt von:** 19 von 74 Engines (25.7%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Win64:MalwareX-gen [Misc]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (19/74):**

| Engine | Erkannter Name |
|--------|----------------|
| APEX | `Malicious` |
| AVG | `Win64:MalwareX-gen [Misc]` |
| AhnLab-V3 | `Packed/Win.MalwareX-gen.R815690` |
| Avast | `Win64:MalwareX-gen [Misc]` |
| Avira | `TR/W64.Agent` |
| Bkav | `W32.Malware.5B97FC28` |
| CrowdStrike | `win/malicious_confidence_90% (D)` |
| Cylance | `Unsafe` |
| Cynet | `Malicious (score: 99)` |
| ESET-NOD32 | `Win64/Packed.VMProtect.AC suspicious application` |
| Elastic | `malicious (high confidence)` |
| F-Secure | `Trojan.TR/W64.Agent` |
| Google | `Detected` |
| Ikarus | `Trojan-Spy.Win64.Agent` |
| Malwarebytes | `VMProtect.Trojan.MalPack.DDS` |
| Rising | `Trojan.Convagent!8.12323 (TFE:5:SZGnL9YSXyM)` |
| SentinelOne | `Static AI - Suspicious PE` |
| Symantec | `ML.Attribute.HighConfidence` |
| Tamiza | `ML:Win64/Generic.T5` |


## Top Tags

- **elf** (49×)
- **Mirai** (36×)
- **apk** (30×)
- **TAJAPPS** (30×)
- **Torii** (25×)
- **GhostBatRAT** (20×)
- **signed** (20×)
- **exe** (16×)
- **honeypot** (13×)
- **cowrie** (10×)
- **ssh** (10×)
- **RatHat** (8×)
- **mirai** (7×)
- **Vidar** (6×)
- **njrat** (5×)

## Änderungen – 24h-Vergleich

- ↑ **Mirai** +9 (34→43)
- neu: **RemusStealer** (1)
- weg: **Prometei** (war 4)

## Änderungen – 7d-Vergleich

- ↓ **unbekannt** -1 (52→51)
- ↑ **Mirai** +9 (34→43)
- ↑ **njrat** +3 (2→5)
- neu: **RemusStealer** (1)
- neu: **RevStealer** (1)
- weg: **Prometei** (war 4)
- weg: **Snowlight** (war 2)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 12.215 MB |
| σ Dateigröße | 22.699 MB |
| Ø Risiko-Score | 73.4/100 |
| Ø Klassifikations-Konfidenz | 76.6% |
| Samples mit VT | 3/101 |
| Samples mit MITRE | 55/101 |
| Eindeutige Familien | 5 |
| Eindeutige Tags | 35 |
| Unbekannte Familien | 3 (3.0%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 19:43 | [30170380b947…](https://bazaar.abuse.ch/sample/30170380b947f8ccfd8468c2e4d176ef6d24c19f3e9b8aac43429f63d8d1087f/) | `doc` | unbekannt | 39.1 | – | – | 🌐HU |
| 19:41 | [4debac4c0f7b…](https://bazaar.abuse.ch/sample/4debac4c0f7bbf38054f631cd4a9c651493e349c777c08b94ba9a8ea25a76af4/) | `elf` | Mirai | 84.5 | – | – | 🇩🇪DE |
| 19:37 | [a294bfe07a9b…](https://bazaar.abuse.ch/sample/a294bfe07a9bd7992fed96e4ef4de42d0c127eea3d550ad7ec436f7d170ee866/) | `elf` | Mirai | 84.4 | – | – | 🇩🇪DE |
| 19:37 | [0aeca6cb680b…](https://bazaar.abuse.ch/sample/0aeca6cb680b1216ecd874118d690ffd66651c7d156c67e7826aaa62f13e659c/) | `elf` | Mirai | 84.4 | – | – | 🇩🇪DE |
| 19:36 | [1921d1f6c974…](https://bazaar.abuse.ch/sample/1921d1f6c9748df007b7a96af91f6817334a7edf5be1306ff83cc4306095ad6e/) | `elf` | Mirai | 84.4 | – | – | 🇩🇪DE |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 31.12.2026 19:46 UTC*