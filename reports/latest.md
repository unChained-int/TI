# MalwareBazaar – 24.12.2026 13:29 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `93ef52eef6e78c673491…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **22** |
| Höchster Score | **97.6/100** – a69246db0f650a63… |
| Häufigste Familie | **unbekannt** (63x) |
| Häufigster Typ | **elf** (40x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 4 Samples |
| MITRE gemappt | 17 Samples |
| Ø Dateigröße | 5.34 MB (σ=17.21) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 40 | 39.6%  ███████ |
| `exe` | 25 | 24.8%  ████ |
| `sh` | 22 | 21.8%  ████ |
| `dll` | 4 | 4.0%   |
| `zip` | 4 | 4.0%   |
| `apk` | 3 | 3.0%   |
| `js` | 2 | 2.0%   |
| `zsh` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 63 | 62.4% |
| 2 | Mirai | 16 | 15.8% |
| 3 | Prometei | 10 | 9.9% |
| 4 | WannaCry | 3 | 3.0% |
| 5 | Hajime | 2 | 2.0% |
| 6 | ConnectWise | 2 | 2.0% |
| 7 | Mozi | 1 | 1.0% |
| 8 | CoinMiner | 1 | 1.0% |
| 9 | Malicious (score: 100) | 1 | 1.0% |
| 10 | MoonPeak | 1 | 1.0% |
| 11 | njrat | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Andere / Unbekannt | 27 | 26.7% | 20% |
| Linux-Malware | 23 | 22.8% | 45% |
| Windows-Malware | 21 | 20.8% | 35% |
| Botnet/IoT | 17 | 16.8% | 95% |
| Ransomware | 3 | 3.0% | 95% |
| RAT | 2 | 2.0% | 85% |
| Android-Malware | 2 | 2.0% | 45% |
| Cryptominer | 2 | 2.0% | 75% |
| Trojaner | 2 | 2.0% | 70% |
| Loader | 2 | 2.0% | 75% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 22 | 21.8% |
| 🟠 HOCH | 6 | 5.9% |
| 🟡 MITTEL | 45 | 44.6% |
| 🟢 NIEDRIG | 28 | 27.7% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [a69246db0f650a…](https://bazaar.abuse.ch/sample/a69246db0f650a633a59faf8cd3a58a410dbc2b0e106db3d973cd96a3397bad4/) | WannaCry | Ransomware | **97.6** | 🔴 KRITISCH | – | – | ? |
| [d2763143a4fa8a…](https://bazaar.abuse.ch/sample/d2763143a4fa8a2cb42d160551728d956da774e53db22027b8ebe9b2b9ddfb51/) | WannaCry | Ransomware | **95.5** | 🔴 KRITISCH | – | – | ? |
| [734c2cdc483964…](https://bazaar.abuse.ch/sample/734c2cdc4839640c06f58da4361d1c4cf98abe6bc791cc1569b57c9712891084/) | Mozi | Botnet/IoT | **84.1** | 🔴 KRITISCH | – | – | ? |
| [f4e41b5c97fc9f…](https://bazaar.abuse.ch/sample/f4e41b5c97fc9fb80647cd2150a3b75cdb5ce2b6a05a007e53bbe0999bba9f46/) | Mirai | Botnet/IoT | **83.9** | 🔴 KRITISCH | – | – | ? |
| [d2df64ee447bf5…](https://bazaar.abuse.ch/sample/d2df64ee447bf5b0fd320ab4903c171f1bbd3de4c9e8cfe08f163d65e5d99daa/) | Mirai | Botnet/IoT | **83.9** | 🔴 KRITISCH | – | – | ? |
| [2c9f8752e0f8d0…](https://bazaar.abuse.ch/sample/2c9f8752e0f8d024ed0f123c890aae760ed21f605fb13e557d552c994f5b365c/) | Mirai | Botnet/IoT | **83.8** | 🔴 KRITISCH | 2.7% | ⚠️ KAUM ERKANNT | ✗ |
| [8f6830baa3b518…](https://bazaar.abuse.ch/sample/8f6830baa3b5186f0905093fccbcc9806481dca4c0c9f58a0cd4b759f551b15e/) | Mirai | Botnet/IoT | **83.4** | 🔴 KRITISCH | – | – | ? |
| [94ecfd023f18ee…](https://bazaar.abuse.ch/sample/94ecfd023f18eedb03d4a1ede0497b04e65d1242cde35ab78100317df727f05d/) | Mirai | Botnet/IoT | **82.7** | 🔴 KRITISCH | – | – | ? |
| [2b93c5120ca664…](https://bazaar.abuse.ch/sample/2b93c5120ca6640444efde789510665968fdb86e3024506a5d6f6d91efa47386/) | Mirai | Botnet/IoT | **82.6** | 🔴 KRITISCH | – | – | ? |
| [293284e74d01ac…](https://bazaar.abuse.ch/sample/293284e74d01acca0b7d1d1a2087dd15a168ab6b0c62d72a23f753d8bc69abfe/) | Mirai | Botnet/IoT | **82.6** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.0% Erkennungsrate (6847/8449 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.0% | 6847/8449 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.5% | 6545/8449 |
| 6 | Ad-Aware | 75.0% | 3/4 |
| 7 | Kaspersky | 74.9% | 6324/8448 |
| 8 | Google | 71.3% | 6020/8445 |
| 9 | Rising | 68.6% | 5799/8449 |
| 10 | Varist | 66.1% | 5579/8444 |
| 11 | Tencent | 65.0% | 5348/8223 |
| 12 | Avast | 64.7% | 5461/8445 |
| 13 | AVG | 64.7% | 5461/8444 |
| 14 | Tamiza | 63.9% | 99/155 |
| 15 | huorong | 61.1% | 5159/8440 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 63 | 62.4% |
| 🪟 Windows | 29 | 28.7% |
| 📦 Archiv | 4 | 4.0% |
| 🤖 Android | 3 | 3.0% |
| ❓ Unbekannt | 2 | 2.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 93 | 92.1% |
| Exploit / N-Day | 3 | 3.0% |
| APK-Sideloading | 3 | 3.0% |
| Drive-By / Exploit-Kit | 2 | 2.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 62 | 61.4% |
| 2 | 🇺🇸 US | 18 | 17.8% |
| 3 | 🌐 MY | 10 | 9.9% |
| 4 | 🇨🇿 CZ | 3 | 3.0% |
| 5 | 🇫🇷 FR | 3 | 3.0% |
| 6 | 🇯🇵 JP | 2 | 2.0% |
| 7 | 🇸🇪 SE | 1 | 1.0% |
| 8 | 🇳🇱 NL | 1 | 1.0% |
| 9 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 17 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 16 |
| Lateral Movement | 16 |
| Command and Control | 1 |
| Collection | 1 |

<details><summary>f4e41b5c97fc9fb80647… – Mirai | 🔴 KRITISCH 83.9/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>d2df64ee447bf5b0fd32… – Mirai | 🔴 KRITISCH 83.9/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [28520df90cb563aa4aaf…](https://bazaar.abuse.ch/sample/28520df90cb563aa4aaf21a6e585f45b614a1c57d7a973c1d7cca0d7aac4a6ad/)

- **Familie:** WannaCry
- **Erkannt von:** 66 von 74 Engines (89.2%)
- **Erkennungsqualität:** ✅ GUT ERKANNT
- **Häufigster Name:** Exploit.CVE-2017-0147.4
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Exploit.CVE-2017-0147.4`

**Erkennende Engines (66/74):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Exploit.CVE-2017-0147.4` |
| APEX | `Malicious` |
| AVG | `Sf:WNCryLdr-A [Trj]` |
| Acronis | `suspicious` |
| AhnLab-V3 | `Trojan/Win32.WannaCryptor.R200894` |
| Antiy-AVL | `Trojan[Exploit]/Win32.CVE-2017-0147` |
| Arcabit | `Exploit.CVE-2017-0147.4` |
| Avast | `Sf:WNCryLdr-A [Trj]` |
| Avira | `TR/Ransom.Gen` |
| BitDefender 🛡️ | `Exploit.CVE-2017-0147.4` |
| Bkav | `W32.Malware.5A611CC6` |
| CAT-QuickHeal | `Ransom.WannaCrypt.S1670344` |
| CTX | `dll.exploit-kit.cve-2017-0147` |
| ClamAV | `Win.Ransomware.Wanna-9769986-0` |
| CrowdStrike | `win/malicious_confidence_100% (W)` |
| Cylance | `Unsafe` |
| Cynet | `Malicious (score: 100)` |
| DeepInstinct | `MALICIOUS` |
| DrWeb | `Trojan.Encoder.11432` |
| ESET-NOD32 | `Win32/Exploit.CVE-2017-0147.A trojan` |
| Elastic | `malicious (high confidence)` |
| Emsisoft | `Exploit.CVE-2017-0147.4 (B)` |
| F-Secure | `Trojan.TR/Ransom.Gen` |
| Fortinet | `W32/WannaCryptor.H!tr.ransom` |
| GData | `Win32.Trojan-Ransom.WannaCry.K` |
| Gridinsoft | `Ransom.Win32.WannaCrypt.ko!s1` |
| Ikarus | `Trojan-Ransom.WannaCry` |
| Jiangmin | `Trojan.Wanna.k` |
| K7AntiVirus | `Trojan ( 00557fc41 )` |
| K7GW | `Trojan ( 00557fc41 )` |
| Kaspersky | `Trojan-Ransom.Win32.Wanna.m` |
| Kingsoft | `Win32.Trojan-Ransom.Wanna.m` |
| Lionic | `Trojan.Win32.Wanna.tpxd` |
| Malwarebytes | `CVE20170147.Trojan.Exploit.DDS` |
| MaxSecure | `WannaCry.W32.040225.Ransomware.YR` |
| McAfeeD | `Real Protect-LS!B88CC22E7D14` |
| MicroWorld-eScan | `Exploit.CVE-2017-0147.4` |
| Microsoft 🛡️ | `Ransom:Win32/WannaCrypt!pz` |
| NANO-Antivirus | `Trojan.Win32.Wanna.epxkni` |
| Paloalto | `generic.ml` |
| Panda | `Trj/CI.A` |
| Rising | `Exploit.EternalBlue!1.AAED (CLASSIC)` |
| Sangfor | `Ransom.Win32.Save.WannaCry` |
| SentinelOne | `Static AI - Malicious PE` |
| Skyhigh | `BehavesLike.Win32.RansomWannaCry.tm` |
| Sophos | `Mal/Wanna-A` |
| Symantec | `Ransom.Wannacry` |
| TACHYON | `Ransom/W32.WannaCry.5267459` |
| Tamiza | `Ransom:Win32/Disguisedxmrigminer.T1` |
| Tencent | `Trojan-Ransom.Win32.Wanna.ha` |
| Trapmine | `malicious.high.ml.score` |
| TrellixENS | `Ransom-WannaCry!B88CC22E7D14` |
| TrendMicro | `Ransom_WCRY.SMALYM` |
| TrendMicro-HouseCall | `Ransom_WCRY.SMALYM` |
| VBA32 | `Hoax.Wanna` |
| VIPRE | `Exploit.CVE-2017-0147.4` |
| Varist | `W32/WannaCrypt.A.gen!Eldorado` |
| ViRobot | `Trojan.Win32.WannaCry.5267459` |
| VirIT | `Trojan.Win32.WannaCry.AA` |
| Webroot | `W32.Ransom.Wannacrypt` |
| Xcitium | `TrojWare.Win32.Ransom.WannaCry.AB@75ge5e` |
| Yandex | `Trojan.GenAsa!+DXFZHdb97c` |
| Zillya | `Exploit.CVE.Win32.1765` |
| ZoneAlarm | `Mal/Wanna-A` |
| alibabacloud | `Exp:Win/CVE.2017.0147` |
| huorong | `TrojanDropper/Agent.mh` |

### [0ad4cc1348f1d4b0474b…](https://bazaar.abuse.ch/sample/0ad4cc1348f1d4b0474b08b3f85e0dc881f8d2e09a0f675c49aa6126c9ba0228/)

- **Familie:** Malicious (score: 100)
- **Erkannt von:** 2 von 74 Engines (2.7%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** Malicious (score: 100)
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (2/74):**

| Engine | Erkannter Name |
|--------|----------------|
| Cynet | `Malicious (score: 100)` |
| Microsoft 🛡️ | `Trojan:Win32/Wacatac.B!ml` |

### [2c9f8752e0f8d024ed0f…](https://bazaar.abuse.ch/sample/2c9f8752e0f8d024ed0f123c890aae760ed21f605fb13e557d552c994f5b365c/)

- **Familie:** Mirai
- **Erkannt von:** 2 von 74 Engines (2.7%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** Trojan.ELF.Mirai.4!c
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (2/74):**

| Engine | Erkannter Name |
|--------|----------------|
| Lionic | `Trojan.ELF.Mirai.4!c` |
| Microsoft 🛡️ | `Trojan:Script/Wacatac.C!ml` |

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

- **elf** (37×)
- **exe** (26×)
- **sh** (22×)
- **honeypot** (20×)
- **Mirai** (15×)
- **Prometei** (10×)
- **signed** (7×)
- **Torii** (6×)
- **dll** (4×)
- **arm** (3×)
- **WannaCry** (3×)
- **apk** (3×)
- **cowrie** (2×)
- **Hajime** (2×)
- **ConnectWise** (2×)

## Änderungen – 24h-Vergleich

- ↑ **unbekannt** +34 (29→63)
- ↓ **Mirai** -37 (53→16)
- ↑ **Prometei** +3 (7→10)
- neu: **WannaCry** (3)
- neu: **Hajime** (2)
- neu: **Mozi** (1)
- neu: **CoinMiner** (1)
- neu: **Malicious (score: 100)** (1)
- neu: **MoonPeak** (1)

## Änderungen – 7d-Vergleich

- ↑ **unbekannt** +20 (43→63)
- ↓ **Mirai** -15 (31→16)
- ↑ **Prometei** +4 (6→10)
- neu: **WannaCry** (3)
- ↑ **Hajime** +1 (1→2)
- ↑ **ConnectWise** +1 (1→2)
- neu: **Mozi** (1)
- neu: **Malicious (score: 100)** (1)
- neu: **MoonPeak** (1)
- weg: **VisionBot** (war 6)
- weg: **FunStealer** (war 3)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 5.343 MB |
| σ Dateigröße | 17.213 MB |
| Ø Risiko-Score | 47.7/100 |
| Ø Klassifikations-Konfidenz | 48.6% |
| Samples mit VT | 4/101 |
| Samples mit MITRE | 17/101 |
| Eindeutige Familien | 11 |
| Eindeutige Tags | 41 |
| Unbekannte Familien | 27 (26.7%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 13:26 | [ed355f2b9a9a…](https://bazaar.abuse.ch/sample/ed355f2b9a9a59c10e2226f9e280d324a8461bcaee610464b97256df788f6c14/) | `exe` | unbekannt | 39.1 | – | – | 🇺🇸US |
| 13:22 | [a3e9556b3bf9…](https://bazaar.abuse.ch/sample/a3e9556b3bf9bbbebeb3a9624bf17c7e9d1e93e235bb9823a1c35436565075c7/) | `elf` | unbekannt | 43.3 | – | – | 🇩🇪DE |
| 13:10 | [a69246db0f65…](https://bazaar.abuse.ch/sample/a69246db0f650a633a59faf8cd3a58a410dbc2b0e106db3d973cd96a3397bad4/) | `dll` | WannaCry | 97.6 | – | – | 🇺🇸US |
| 13:04 | [21b4b84b0940…](https://bazaar.abuse.ch/sample/21b4b84b094075346e32d3fe03b8255076f0c6b357756c8596f3d63c4b266bfe/) | `exe` | unbekannt | 80.9 | – | – | 🌐JP |
| 12:59 | [a7fa6762d516…](https://bazaar.abuse.ch/sample/a7fa6762d51600efbd938877340dd12d7cad095d224c366bf5e6377bcd5fdba0/) | `apk` | unbekannt | 42.9 | – | – | 🌐JP |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 24.12.2026 13:29 UTC*