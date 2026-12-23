# MalwareBazaar – 23.12.2026 22:41 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `93ef52eef6e78c673491…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **70** |
| Höchster Score | **84.5/100** – d3971ff52c65bb43… |
| Häufigste Familie | **Mirai** (63x) |
| Häufigster Typ | **elf** (79x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 4 Samples |
| MITRE gemappt | 64 Samples |
| Ø Dateigröße | 1.47 MB (σ=7.54) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 79 | 78.2%  ███████████████ |
| `exe` | 7 | 6.9%  █ |
| `zip` | 4 | 4.0%   |
| `sh` | 4 | 4.0%   |
| `iso` | 3 | 3.0%   |
| `apk` | 2 | 2.0%   |
| `bat` | 1 | 1.0%   |
| `js` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | Mirai | 63 | 62.4% |
| 2 | unbekannt | 29 | 28.7% |
| 3 | Prometei | 7 | 6.9% |
| 4 | WARDENStealer | 1 | 1.0% |
| 5 | njrat | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Botnet/IoT | 63 | 62.4% | 95% |
| Linux-Malware | 16 | 15.8% | 45% |
| Andere / Unbekannt | 7 | 6.9% | 20% |
| Trojaner | 4 | 4.0% | 72% |
| Infostealer | 4 | 4.0% | 75% |
| Windows-Malware | 2 | 2.0% | 35% |
| Android-Malware | 2 | 2.0% | 45% |
| Skript/Dropper | 1 | 1.0% | 35% |
| Loader | 1 | 1.0% | 75% |
| RAT | 1 | 1.0% | 95% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 70 | 69.3% |
| 🟠 HOCH | 3 | 3.0% |
| 🟡 MITTEL | 21 | 20.8% |
| 🟢 NIEDRIG | 7 | 6.9% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [d3971ff52c65bb…](https://bazaar.abuse.ch/sample/d3971ff52c65bb439c0b6b6e9248dc333a7afcdd427630ec97241b06628263c2/) | Mirai | Botnet/IoT | **84.5** | 🔴 KRITISCH | – | – | ? |
| [350ff27d8880ab…](https://bazaar.abuse.ch/sample/350ff27d8880ab859fe5b245d7ca1d85b02d3c3e9cf00d662c6acad64538790b/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |
| [4aa2cddac34103…](https://bazaar.abuse.ch/sample/4aa2cddac34103f199210502346536c84805f35cdc0930e922fff866de423f6b/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |
| [c4c063c0680380…](https://bazaar.abuse.ch/sample/c4c063c068038014cd6dc885d22074cf44934c63d6487919882fdd516e9ba861/) | Mirai | Botnet/IoT | **84.1** | 🔴 KRITISCH | – | – | ? |
| [a5ee7fee038940…](https://bazaar.abuse.ch/sample/a5ee7fee038940479a69a02f65da2fe4ee59042d8fdffaf50efe849c06dc4b53/) | Mirai | Botnet/IoT | **84.1** | 🔴 KRITISCH | – | – | ? |
| [440ce51e8c01a3…](https://bazaar.abuse.ch/sample/440ce51e8c01a376ba9efa0490240ffe800aca93fe7fc1bd41c66326f05e22b6/) | unbekannt | Trojaner | **83.6** | 🔴 KRITISCH | – | – | ? |
| [56e6426dbf5cee…](https://bazaar.abuse.ch/sample/56e6426dbf5ceeba1d6023ffc616abd83549e2b835f574ac1fde12c5f53416c0/) | unbekannt | Trojaner | **83.6** | 🔴 KRITISCH | – | – | ? |
| [efe49740f8c42f…](https://bazaar.abuse.ch/sample/efe49740f8c42f1f82b0ea469e9f044f8b9d888f4cc60a33dbbbefe163fe5b62/) | unbekannt | Trojaner | **83.6** | 🔴 KRITISCH | – | – | ? |
| [586ccbbf64f69e…](https://bazaar.abuse.ch/sample/586ccbbf64f69e5fc43bbaedf9c304b06496c243db6c597ab2a71eecd7a030bd/) | Mirai | Botnet/IoT | **83.6** | 🔴 KRITISCH | – | – | ? |
| [f3e080a5aabb2e…](https://bazaar.abuse.ch/sample/f3e080a5aabb2e843795cfaeec1cb0d69bc4860190e84e18b7b2283e5e8abf39/) | Mirai | Botnet/IoT | **83.5** | 🔴 KRITISCH | 12.2% | 🟡 SCHWACH ERKANNT | ✗ |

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

**Microsoft Defender (Pflicht-Check):** 81.0% Erkennungsrate (6839/8441 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.0% | 6839/8441 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.5% | 6540/8441 |
| 6 | Ad-Aware | 75.0% | 3/4 |
| 7 | Kaspersky | 74.9% | 6319/8440 |
| 8 | Google | 71.3% | 6016/8437 |
| 9 | Rising | 68.7% | 5795/8441 |
| 10 | Varist | 66.1% | 5574/8436 |
| 11 | Tencent | 65.0% | 5343/8215 |
| 12 | Avast | 64.7% | 5456/8437 |
| 13 | AVG | 64.7% | 5456/8436 |
| 14 | Tamiza | 63.9% | 94/147 |
| 15 | huorong | 61.1% | 5154/8432 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 86 | 85.1% |
| 🪟 Windows | 8 | 7.9% |
| 📦 Archiv | 4 | 4.0% |
| 🤖 Android | 2 | 2.0% |
| ❓ Unbekannt | 1 | 1.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 98 | 97.0% |
| APK-Sideloading | 2 | 2.0% |
| Drive-By / Exploit-Kit | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 81 | 80.2% |
| 2 | 🇺🇸 US | 7 | 6.9% |
| 3 | 🇭🇺 HU | 5 | 5.0% |
| 4 | 🌐 CL | 3 | 3.0% |
| 5 | 🇨🇭 CH | 2 | 2.0% |
| 6 | 🇳🇱 NL | 1 | 1.0% |
| 7 | 🇫🇷 FR | 1 | 1.0% |
| 8 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 64 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 63 |
| Lateral Movement | 63 |
| Command and Control | 1 |
| Collection | 1 |

<details><summary>d3971ff52c65bb439c0b… – Mirai | 🔴 KRITISCH 84.5/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>350ff27d8880ab859fe5… – Mirai | 🔴 KRITISCH 84.2/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>4aa2cddac34103f19921… – Mirai | 🔴 KRITISCH 84.2/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>c4c063c068038014cd6d… – Mirai | 🔴 KRITISCH 84.1/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>a5ee7fee038940479a69… – Mirai | 🔴 KRITISCH 84.1/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [71518015c698308c30c0…](https://bazaar.abuse.ch/sample/71518015c698308c30c038939a463ddd86bacb844c82a6a568fa86013f66c617/)

- **Familie:** Mirai
- **Erkannt von:** 16 von 74 Engines (21.6%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:Mirai-SJ [Trj]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (16/74):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:Mirai-SJ [Trj]` |
| Antiy-AVL | `Trojan[Backdoor]/Linux.Mirai` |
| Avast | `ELF:Mirai-SJ [Trj]` |
| Avast-Mobile | `FileRepMalware [Trj]` |
| Avira | `TR/LINUX.Mirai.SJ` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.Mirai.10201` |
| Elastic | `Linux.Trojan.Mirai` |
| F-Secure | `Trojan.TR/LINUX.Mirai.SJ` |
| Google | `Detected` |
| Ikarus | `Backdoor.Linux.Mirai` |
| McAfeeD | `Trojan:Linux/Mirai.ERC` |
| SentinelOne | `Static AI - Malicious ELF` |
| Tamiza | `Backdoor:Linux/Gafgyt.B` |
| Varist | `E32/Mirai.DH.gen!Eldorado` |
| alibabacloud | `DDOS:Linux/Mirai` |

### [f3e080a5aabb2e843795…](https://bazaar.abuse.ch/sample/f3e080a5aabb2e843795cfaeec1cb0d69bc4860190e84e18b7b2283e5e8abf39/)

- **Familie:** Mirai
- **Erkannt von:** 9 von 74 Engines (12.2%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Trojan.ELF.Mirai.4!c
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (9/74):**

| Engine | Erkannter Name |
|--------|----------------|
| Antiy-AVL | `Trojan[Backdoor]/Linux.Mirai` |
| Google | `Detected` |
| Ikarus | `Trojan.Linux.Mirai` |
| Lionic | `Trojan.ELF.Mirai.4!c` |
| McAfeeD | `Trojan:Linux/Mirai.ERC` |
| Microsoft 🛡️ | `Backdoor:Linux/Mirai.DA!MTB` |
| Sangfor | `Suspicious.Linux.Save.a` |
| Tamiza | `Backdoor:Linux/Gafgyt.B` |
| Varist | `E32/Mirai.DU.gen!Eldorado` |

### [b16f60a21c2e18c28c53…](https://bazaar.abuse.ch/sample/b16f60a21c2e18c28c53b7ee61fd6592e7e3fed06aeb587ca0cd7542747ca3d4/)

- **Familie:** Prometei
- **Erkannt von:** 32 von 74 Engines (43.2%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Trojan.Linux.Prometei.118
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Trojan.Linux.Prometei.118`

**Erkennende Engines (32/74):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Trojan.Linux.Prometei.118` |
| AVG | `ELF:Prometei-D [Trj]` |
| Antiy-AVL | `Trojan[Backdoor]/Linux.Prometei` |
| Arcabit | `Trojan.Linux.Prometei.118` |
| Avast | `ELF:Prometei-D [Trj]` |
| Avast-Mobile | `ELF:Prometei-B [Trj]` |
| Avira | `TR/LINUX.Prometei.D` |
| BitDefender 🛡️ | `Trojan.Linux.Prometei.118` |
| CTX | `elf.trojan.prometei` |
| ClamAV | `Unix.Trojan.Prometei-10045459-0` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.BackDoor.Prometei.12` |
| ESET-NOD32 | `Linux/Prometei.B trojan` |
| Elastic | `Linux.Hacktool.Flooder` |
| Emsisoft | `Trojan.Linux.Prometei.118 (B)` |
| F-Secure | `Trojan.TR/LINUX.Prometei.D` |
| Fortinet | `Linux/Prometei.B!tr` |
| GData | `Trojan.Linux.Prometei.118` |
| Google | `Detected` |
| Ikarus | `Trojan.Linux.Prometei` |
| Kaspersky | `HEUR:Backdoor.Linux.Prometei.a` |
| McAfeeD | `Trojan:Win/Prometei.P` |
| MicroWorld-eScan | `Trojan.Linux.Prometei.118` |
| Microsoft 🛡️ | `Trojan:Linux/CoinMiner.MK!MTB` |
| Rising | `Backdoor.Prometei/Linux!1.DBE7 (CLASSIC)` |
| SentinelOne | `Static AI - Malicious ELF` |
| Skyhigh | `Prometei!8D38BEC6EAFB` |
| Tamiza | `Backdoor:Linux/CoinMiner.T1` |
| Tencent | `Backdoor.Linux.Prometei.c` |
| VIPRE | `Trojan.Linux.Prometei.118` |
| Varist | `E64/PrometeiS.C` |
| huorong | `Trojan/Prometei.c` |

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

- **elf** (75×)
- **Mirai** (63×)
- **Torii** (55×)
- **Prometei** (7×)
- **exe** (6×)
- **honeypot** (6×)
- **zip** (4×)
- **sh** (4×)
- **banker** (3×)
- **signed** (3×)
- **ChromeExtension** (3×)
- **Infostealer** (3×)
- **Roblox** (3×)
- **iso** (3×)
- **82-153-205-224** (2×)

## Änderungen – 24h-Vergleich

- ↑ **Mirai** +3 (60→63)
- ↑ **unbekannt** +2 (27→29)
- neu: **WARDENStealer** (1)

## Änderungen – 7d-Vergleich

- ↑ **Mirai** +36 (27→63)
- ↓ **unbekannt** -17 (46→29)
- ↑ **Prometei** +2 (5→7)
- weg: **VisionBot** (war 8)
- weg: **FunStealer** (war 3)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 1.474 MB |
| σ Dateigröße | 7.542 MB |
| Ø Risiko-Score | 70.1/100 |
| Ø Klassifikations-Konfidenz | 77.2% |
| Samples mit VT | 4/101 |
| Samples mit MITRE | 64/101 |
| Eindeutige Familien | 5 |
| Eindeutige Tags | 34 |
| Unbekannte Familien | 7 (6.9%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 22:38 | [440ce51e8c01…](https://bazaar.abuse.ch/sample/440ce51e8c01a376ba9efa0490240ffe800aca93fe7fc1bd41c66326f05e22b6/) | `exe` | unbekannt | 83.6 | – | – | 🌐CL |
| 22:37 | [ddbb8b016196…](https://bazaar.abuse.ch/sample/ddbb8b016196997a5f1c3bea460b48c64c00c930126d24e205085eb4f8189c20/) | `exe` | unbekannt | 39.1 | – | – | 🇩🇪DE |
| 22:36 | [56e6426dbf5c…](https://bazaar.abuse.ch/sample/56e6426dbf5ceeba1d6023ffc616abd83549e2b835f574ac1fde12c5f53416c0/) | `exe` | unbekannt | 83.6 | – | – | 🌐CL |
| 22:36 | [efe49740f8c4…](https://bazaar.abuse.ch/sample/efe49740f8c42f1f82b0ea469e9f044f8b9d888f4cc60a33dbbbefe163fe5b62/) | `exe` | unbekannt | 83.6 | – | – | 🌐CL |
| 22:34 | [f59a5326f4e8…](https://bazaar.abuse.ch/sample/f59a5326f4e8afceb533fe7e18f0fa6a988144f6ad081571309804b6fce0bf6a/) | `exe` | WARDENStealer | 82.1 | – | – | 🇩🇪DE |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 23.12.2026 22:41 UTC*