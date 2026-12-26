# MalwareBazaar – 26.12.2026 12:39 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `93ef52eef6e78c673491…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **68** |
| Höchster Score | **96.7/100** – 6362f5a2775dbf6b… |
| Häufigste Familie | **Mirai** (65x) |
| Häufigster Typ | **elf** (78x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 4 Samples |
| MITRE gemappt | 67 Samples |
| Ø Dateigröße | 4.91 MB (σ=18.43) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 78 | 77.2%  ███████████████ |
| `exe` | 8 | 7.9%  █ |
| `apk` | 7 | 6.9%  █ |
| `sh` | 3 | 3.0%   |
| `py` | 1 | 1.0%   |
| `msi` | 1 | 1.0%   |
| `dll` | 1 | 1.0%   |
| `macho` | 1 | 1.0%   |
| `zip` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | Mirai | 65 | 64.4% |
| 2 | unbekannt | 30 | 29.7% |
| 3 | Prometei | 2 | 2.0% |
| 4 | ConnectWise | 1 | 1.0% |
| 5 | WannaCry | 1 | 1.0% |
| 6 | Vidar | 1 | 1.0% |
| 7 | njrat | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Botnet/IoT | 65 | 64.4% | 95% |
| Linux-Malware | 14 | 13.9% | 45% |
| Windows-Malware | 7 | 6.9% | 35% |
| Android-Malware | 6 | 5.9% | 45% |
| Andere / Unbekannt | 5 | 5.0% | 20% |
| RAT | 2 | 2.0% | 85% |
| Ransomware | 1 | 1.0% | 95% |
| Infostealer | 1 | 1.0% | 95% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 68 | 67.3% |
| 🟠 HOCH | 1 | 1.0% |
| 🟡 MITTEL | 27 | 26.7% |
| 🟢 NIEDRIG | 5 | 5.0% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [6362f5a2775dbf…](https://bazaar.abuse.ch/sample/6362f5a2775dbf6bb22e308d459cb51e170d61408fef7ff3f3573bc8bf148578/) | WannaCry | Ransomware | **96.7** | 🔴 KRITISCH | – | – | ? |
| [a7ebd99e040e43…](https://bazaar.abuse.ch/sample/a7ebd99e040e4334040b4d9609468c3fa709ef6fdcb847dbef76350e925c5632/) | Vidar | Infostealer | **87.8** | 🔴 KRITISCH | – | – | ? |
| [11ebbe3864323d…](https://bazaar.abuse.ch/sample/11ebbe3864323db3a1368b97b0276a438e6c1646517366e19ceedd0d0cf11d4f/) | Mirai | Botnet/IoT | **86.1** | 🔴 KRITISCH | 9.5% | ⚠️ KAUM ERKANNT | ✗ |
| [91302aa5d63384…](https://bazaar.abuse.ch/sample/91302aa5d633841761845aa6e7973c545d65a1a74a44916e48fa865242386ea4/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [4b6cbf08eb4e36…](https://bazaar.abuse.ch/sample/4b6cbf08eb4e361088169587fa0d84bc89a3bc61fe76324e80bcc904de73a9fc/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [26f1680ef464fd…](https://bazaar.abuse.ch/sample/26f1680ef464fd913c20eac77bf9b21a8c5fb823630f1dd3f8b97c5d9e1dd4a7/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [a066dad1e49015…](https://bazaar.abuse.ch/sample/a066dad1e49015a2372e86f749f9c9285fb7616e8b797aea4ce569f064e6d4ab/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [b337386830f7c2…](https://bazaar.abuse.ch/sample/b337386830f7c2a7fe987ed4460f86d4574abad6d85790fdd1ad32f5f2c7eec5/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [59187d47b855e7…](https://bazaar.abuse.ch/sample/59187d47b855e7e4c08573c5ad58cfa40e0c19f7913c398a5583c9359c3ea9a2/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [ae3bbb630cfe48…](https://bazaar.abuse.ch/sample/ae3bbb630cfe487d84ffa17f9969d89742b8a19b88e594fb37a8a95737955fc2/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.0% Erkennungsrate (6873/8483 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.0% | 6873/8483 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.4% | 6570/8483 |
| 6 | Ad-Aware | 75.0% | 3/4 |
| 7 | Kaspersky | 74.8% | 6345/8482 |
| 8 | Google | 71.3% | 6045/8479 |
| 9 | Rising | 68.6% | 5821/8483 |
| 10 | Varist | 66.0% | 5596/8478 |
| 11 | Tamiza | 66.0% | 124/188 |
| 12 | Tencent | 65.0% | 5369/8257 |
| 13 | Avast | 64.7% | 5484/8479 |
| 14 | AVG | 64.7% | 5484/8478 |
| 15 | huorong | 61.1% | 5181/8474 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 81 | 80.2% |
| 🪟 Windows | 10 | 9.9% |
| 🤖 Android | 7 | 6.9% |
| ❓ Unbekannt | 1 | 1.0% |
| 🍎 macOS | 1 | 1.0% |
| 📦 Archiv | 1 | 1.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 92 | 91.1% |
| APK-Sideloading | 7 | 6.9% |
| Trojanisierte Software | 1 | 1.0% |
| Exploit / N-Day | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 74 | 73.3% |
| 2 | 🇺🇸 US | 16 | 15.8% |
| 3 | 🇨🇦 CA | 3 | 3.0% |
| 4 | 🇫🇷 FR | 2 | 2.0% |
| 5 | 🌐 MY | 1 | 1.0% |
| 6 | 🇪🇸 ES | 1 | 1.0% |
| 7 | 🇯🇵 JP | 1 | 1.0% |
| 8 | 🇮🇳 IN | 1 | 1.0% |
| 9 | 🇳🇱 NL | 1 | 1.0% |
| 10 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 67 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 65 |
| Lateral Movement | 65 |
| Collection | 2 |
| Credential Access | 1 |
| Exfiltration | 1 |
| Command and Control | 1 |

<details><summary>a7ebd99e040e4334040b… – Vidar | 🔴 KRITISCH 87.8/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Credential Access | [T1555](https://attack.mitre.org/techniques/T1555/) | Credentials from Password Stores |
| Collection | [T1005](https://attack.mitre.org/techniques/T1005/) | Data from Local System |
| Exfiltration | [T1041](https://attack.mitre.org/techniques/T1041/) | Exfiltration Over C2 Channel |

</details>
<details><summary>11ebbe3864323db3a136… – Mirai | 🔴 KRITISCH 86.1/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>91302aa5d63384176184… – Mirai | 🔴 KRITISCH 84.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>4b6cbf08eb4e36108816… – Mirai | 🔴 KRITISCH 84.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [11ebbe3864323db3a136…](https://bazaar.abuse.ch/sample/11ebbe3864323db3a1368b97b0276a438e6c1646517366e19ceedd0d0cf11d4f/)

- **Familie:** Mirai
- **Erkannt von:** 7 von 74 Engines (9.5%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** Linux/Mirai.FRY trojan
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (7/74):**

| Engine | Erkannter Name |
|--------|----------------|
| ESET-NOD32 | `Linux/Mirai.FRY trojan` |
| Google | `Detected` |
| Ikarus | `Trojan.Linux.Mirai` |
| SentinelOne | `Static AI - Suspicious ELF` |
| Tamiza | `Trojan:Linux/KworkerBotnet.T3` |
| Tencent | `Linux.Trojan.Linux.Hjgl` |
| alibabacloud | `DDoS:Linux/Mirai.FVT` |

### [562f0450a5a41680ab46…](https://bazaar.abuse.ch/sample/562f0450a5a41680ab464da4458e93c4505a4ddefd7b68e326ddbebf642cba64/)

- **Familie:** Mirai
- **Erkannt von:** 38 von 74 Engines (51.3%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Gen:Variant.Linux.Mirai.33
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Gen:Variant.Linux.Mirai.33`

**Erkennende Engines (38/74):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Gen:Variant.Linux.Mirai.33` |
| AVG | `ELF:Mirai-AH [Trj]` |
| AhnLab-V3 | `Linux/Mirai.Gen` |
| Antiy-AVL | `Trojan[Backdoor]/Linux.Mirai` |
| Arcabit | `Trojan.Linux.Mirai.33` |
| Avast | `ELF:Mirai-AH [Trj]` |
| Avast-Mobile | `ELF:Mirai-AH [Trj]` |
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
| Fortinet | `Linux/Mirai.B!tr` |
| GData | `Linux.Trojan.Mirai.B` |
| Google | `Detected` |
| Gridinsoft | `Susp.U.XOREncoded.sd!yf` |
| Ikarus | `Backdoor.Linux.Mirai` |
| Kaspersky | `HEUR:Backdoor.Linux.Mirai.fg` |
| MicroWorld-eScan | `Gen:Variant.Linux.Mirai.33` |
| Microsoft 🛡️ | `Backdoor:Linux/Mirai.AS!xp` |
| Rising | `Backdoor.Mirai/Linux!1.12D96 (CLASSIC)` |
| SentinelOne | `Static AI - Malicious ELF` |
| Skyhigh | `Lnx/Mirai-FEBO!0F616AD13C46` |
| Sophos | `Linux/DDoS-CI` |
| Symantec | `Linux.Mirai` |
| Tamiza | `Backdoor:Linux/Mirai.C` |
| Tencent | `Trojan.Linux.Mirai.ck` |
| TrellixENS | `Lnx/Mirai-FEBO!0F616AD13C46` |
| TrendMicro | `Possible_MIRAI.SMLBD1` |
| TrendMicro-HouseCall | `Possible_MIRAI.SMLBD1` |
| VIPRE | `Gen:Variant.Linux.Mirai.33` |
| ZoneAlarm | `Linux/DDoS-CI` |
| huorong | `Trojan/Linux.Mirai.i` |

### [a5e1368973c38d631ad8…](https://bazaar.abuse.ch/sample/a5e1368973c38d631ad8d5a27fbe29c4ed2958bc7e84536e0562066b051c785a/)

- **Familie:** Mirai
- **Erkannt von:** 13 von 74 Engines (17.6%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:Mirai-AJJ [PUP]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (13/74):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:Mirai-AJJ [PUP]` |
| Antiy-AVL | `Trojan/Linux.Mirai` |
| Avast | `ELF:Mirai-AJJ [PUP]` |
| Avira | `PUA/LINUX.Mirai.AJJ` |
| Cynet | `Malicious (score: 99)` |
| ESET-NOD32 | `Linux/Mirai_AGen.AIH trojan` |
| F-Secure | `PotentialRisk.PUA/LINUX.Mirai.AJJ` |
| Google | `Detected` |
| Ikarus | `Trojan.Linux.MiraiTR` |
| McAfeeD | `Trojan:Linux/Mirai.ERC` |
| Microsoft 🛡️ | `Trojan:Linux/Mirai.Y!MTB` |
| Sangfor | `Suspicious.Linux.Save.a` |
| Tamiza | `Backdoor:Linux/Gafgyt.B` |

### [93ef52eef6e78c673491…](https://bazaar.abuse.ch/sample/93ef52eef6e78c673491e3decdf35a93371a8fdbcfe95815980eef4a64e80440/) ⭐ **WOCHEN-SAMPLE**

- **Familie:** njrat
- **Erkannt von:** 60 von 74 Engines (81.1%)
- **Erkennungsqualität:** ✅ GUT ERKANNT
- **Häufigster Name:** Gen:Heur.MSIL.Krypt.!cdmip!.2
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Gen:Heur.MSIL.Krypt.!cdmip!.2`

**Erkennende Engines (60/74):**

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
| VirIT | `Trojan.Win32.MSIL_Heur.A` |
| Webroot | `W32.Malware.gen` |
| Zillya | `Trojan.Bladabindi.Win32.194814` |
| ZoneAlarm | `Troj/MSIL-TMU` |
| alibabacloud | `Trojan:MSIL/Bladabindi.HTZ2XJC` |
| huorong | `Trojan/MSIL.Agent.q` |


## Top Tags

- **elf** (78×)
- **Mirai** (58×)
- **Torii** (22×)
- **apk** (7×)
- **mirai** (7×)
- **TAJAPPS** (6×)
- **signed** (6×)
- **exe** (6×)
- **honeypot** (5×)
- **cowrie** (4×)
- **ssh** (4×)
- **sh** (3×)
- **enthec** (3×)
- **Prometei** (2×)
- **GhostBatRAT** (1×)

## Änderungen – 24h-Vergleich

- ↑ **Mirai** +16 (49→65)
- ↓ **unbekannt** -8 (38→30)
- neu: **WannaCry** (1)
- neu: **Vidar** (1)
- weg: **Snowlight** (war 2)

## Änderungen – 7d-Vergleich

- ↑ **Mirai** +31 (34→65)
- ↓ **unbekannt** -14 (44→30)
- ↓ **Prometei** -4 (6→2)
- neu: **WannaCry** (1)
- neu: **Vidar** (1)
- weg: **VisionBot** (war 3)
- weg: **FunStealer** (war 3)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 4.911 MB |
| σ Dateigröße | 18.430 MB |
| Ø Risiko-Score | 69.5/100 |
| Ø Klassifikations-Konfidenz | 77.0% |
| Samples mit VT | 4/101 |
| Samples mit MITRE | 67/101 |
| Eindeutige Familien | 7 |
| Eindeutige Tags | 29 |
| Unbekannte Familien | 5 (5.0%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 12:35 | [ab66a39556a1…](https://bazaar.abuse.ch/sample/ab66a39556a1e74089d82de52c39e7fcd924fced77d0106a482ab6835e7aefab/) | `apk` | unbekannt | 81.2 | – | – | 🇺🇸US |
| 12:34 | [b763f2ac73e6…](https://bazaar.abuse.ch/sample/b763f2ac73e6e60de1cf0a672d659ffeeea8650be8a4b574dfa1c6f4ce12d6b7/) | `apk` | unbekannt | 43.3 | – | – | 🇺🇸US |
| 12:28 | [a21b43243d91…](https://bazaar.abuse.ch/sample/a21b43243d9186e993e143dc2552d5d2413f2a13cdfa7ea239b445772a800427/) | `sh` | unbekannt | 32.6 | – | – | 🇩🇪DE |
| 12:28 | [a8d19ed6ba8c…](https://bazaar.abuse.ch/sample/a8d19ed6ba8c2f89860dbcf274a28cca3c2fe415096aa5b987dbb2164277002c/) | `elf` | unbekannt | 43.2 | – | – | 🇩🇪DE |
| 12:27 | [91302aa5d633…](https://bazaar.abuse.ch/sample/91302aa5d633841761845aa6e7973c545d65a1a74a44916e48fa865242386ea4/) | `elf` | Mirai | 84.4 | – | – | 🇩🇪DE |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 26.12.2026 12:39 UTC*