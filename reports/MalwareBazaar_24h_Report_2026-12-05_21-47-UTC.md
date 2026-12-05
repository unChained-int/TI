# MalwareBazaar – 05.12.2026 21:47 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `8c7f234429d2abf24af3…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **42** |
| Höchster Score | **92.6/100** – 3df6da7be521f5c9… |
| Häufigste Familie | **unbekannt** (54x) |
| Häufigster Typ | **elf** (47x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 4 Samples |
| MITRE gemappt | 30 Samples |
| Ø Dateigröße | 4.81 MB (σ=17.20) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 47 | 46.5%  █████████ |
| `exe` | 25 | 24.8%  ████ |
| `ps1` | 10 | 9.9%  █ |
| `jar` | 7 | 6.9%  █ |
| `zip` | 3 | 3.0%   |
| `macho` | 3 | 3.0%   |
| `sh` | 3 | 3.0%   |
| `lnk` | 1 | 1.0%   |
| `bat` | 1 | 1.0%   |
| `dll` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 54 | 53.5% |
| 2 | Mirai | 26 | 25.7% |
| 3 | Prometei | 8 | 7.9% |
| 4 | Snowlight | 5 | 5.0% |
| 5 | CoinMiner | 2 | 2.0% |
| 6 | Gh0stRAT | 1 | 1.0% |
| 7 | QuasarRAT | 1 | 1.0% |
| 8 | Meterpreter | 1 | 1.0% |
| 9 | Amadey | 1 | 1.0% |
| 10 | Detected | 1 | 1.0% |
| 11 | njrat | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Botnet/IoT | 28 | 27.7% | 93% |
| Linux-Malware | 20 | 19.8% | 45% |
| Windows-Malware | 18 | 17.8% | 35% |
| RAT | 12 | 11.9% | 78% |
| Andere / Unbekannt | 8 | 7.9% | 20% |
| Skript/Dropper | 8 | 7.9% | 35% |
| Infostealer | 2 | 2.0% | 75% |
| Cryptominer | 2 | 2.0% | 75% |
| Backdoor | 1 | 1.0% | 95% |
| Post-Exploitation | 1 | 1.0% | 75% |
| Loader | 1 | 1.0% | 95% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 42 | 41.6% |
| 🟠 HOCH | 5 | 5.0% |
| 🟡 MITTEL | 46 | 45.5% |
| 🟢 NIEDRIG | 8 | 7.9% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [3df6da7be521f5…](https://bazaar.abuse.ch/sample/3df6da7be521f5c9a7c296cdda640f26c471c7d2cb2c19200eb22f7c5245f3a2/) | Gh0stRAT | Backdoor | **92.6** | 🔴 KRITISCH | – | – | ? |
| [15cb8b3b7ea79e…](https://bazaar.abuse.ch/sample/15cb8b3b7ea79e8c08cff144b8aca6a3be387e267c177de439e85c8b67af2f8b/) | QuasarRAT | RAT | **89.1** | 🔴 KRITISCH | – | – | ? |
| [62535b50b73dec…](https://bazaar.abuse.ch/sample/62535b50b73dec8501a2d7d92a0ac3244b57de36faac766555a833b065d1cb7b/) | Meterpreter | Post-Exploitat | **86.2** | 🔴 KRITISCH | – | – | ? |
| [ce6da425a55440…](https://bazaar.abuse.ch/sample/ce6da425a554409ec86e7d0a161d89efaab032017253aa60a23ada0a39b72d03/) | Mirai | Botnet/IoT | **83.9** | 🔴 KRITISCH | – | – | ? |
| [5e7d0cadc62e73…](https://bazaar.abuse.ch/sample/5e7d0cadc62e731f50aa816fb39c6f582f32a3d4c135bf20c8b7e6fb0a003b89/) | Mirai | Botnet/IoT | **83.9** | 🔴 KRITISCH | – | – | ? |
| [712f460a06fe6d…](https://bazaar.abuse.ch/sample/712f460a06fe6dbb75d2de86cc09d8b5ecb0c7262646b332c8c23e7462f2988f/) | Mirai | Botnet/IoT | **82.3** | 🔴 KRITISCH | – | – | ? |
| [70c3323eaa8f28…](https://bazaar.abuse.ch/sample/70c3323eaa8f284aa1d203a85363899527719b6826cefd31f733eecd48417ea7/) | Mirai | Botnet/IoT | **82.2** | 🔴 KRITISCH | – | – | ? |
| [c07aa744ec99f1…](https://bazaar.abuse.ch/sample/c07aa744ec99f129e9e4d1f7d751d647a830c08e7ad605125836aca6a2298020/) | Mirai | Botnet/IoT | **82.1** | 🔴 KRITISCH | – | – | ? |
| [fbb46c3c51e3a9…](https://bazaar.abuse.ch/sample/fbb46c3c51e3a966249397968e0e5111a230dd3153e93ee98509b509234fa905/) | Mirai | Botnet/IoT | **82.1** | 🔴 KRITISCH | – | – | ? |
| [ec1d82bbc5d035…](https://bazaar.abuse.ch/sample/ec1d82bbc5d035ed7d530ff1aaca3362af10aaafd502ef7bfd56a6fa2eb74b73/) | Mirai | Botnet/IoT | **82.1** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.2% Erkennungsrate (6693/8247 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.0% | 23/25 |
| 2 | Microsoft 🛡️ | 81.2% | 6693/8247 |
| 3 | McAfee-GW-Edition | 80.0% | 4/5 |
| 4 | MAX | 80.0% | 8/10 |
| 5 | ESET-NOD32 | 77.5% | 6390/8247 |
| 6 | Kaspersky | 75.4% | 6215/8246 |
| 7 | Ad-Aware | 75.0% | 3/4 |
| 8 | Google | 71.3% | 5876/8243 |
| 9 | Rising | 68.7% | 5662/8247 |
| 10 | Varist | 66.1% | 5452/8242 |
| 11 | Tencent | 65.3% | 5240/8021 |
| 12 | Avast | 65.0% | 5354/8243 |
| 13 | AVG | 65.0% | 5354/8242 |
| 14 | huorong | 61.2% | 5039/8239 |
| 15 | McAfeeD | 61.2% | 5046/8239 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 62 | 61.4% |
| 🪟 Windows | 28 | 27.7% |
| ❓ Unbekannt | 5 | 5.0% |
| 📦 Archiv | 3 | 3.0% |
| 🍎 macOS | 3 | 3.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 99 | 98.0% |
| Exploit / N-Day | 1 | 1.0% |
| MaaS-Loader | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 55 | 54.5% |
| 2 | 🇺🇸 US | 21 | 20.8% |
| 3 | 🇭🇺 HU | 6 | 5.9% |
| 4 | 🇫🇷 FR | 6 | 5.9% |
| 5 | 🇨🇭 CH | 4 | 4.0% |
| 6 | 🇸🇬 SG | 2 | 2.0% |
| 7 | 🇳🇱 NL | 2 | 2.0% |
| 8 | 🇨🇦 CA | 1 | 1.0% |
| 9 | 🇦🇹 AT | 1 | 1.0% |
| 10 | 🇨🇿 CZ | 1 | 1.0% |
| 11 | 🇧🇷 BR | 1 | 1.0% |
| 12 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 30 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 27 |
| Lateral Movement | 27 |
| Command and Control | 2 |
| Exfiltration | 1 |
| Execution | 1 |
| Persistence | 1 |
| Collection | 1 |

<details><summary>15cb8b3b7ea79e8c08cf… – QuasarRAT | 🔴 KRITISCH 89.1/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1219](https://attack.mitre.org/techniques/T1219/) | Remote Access Software |
| Exfiltration | [T1041](https://attack.mitre.org/techniques/T1041/) | Exfiltration Over C2 Channel |

</details>
<details><summary>ce6da425a554409ec86e… – Mirai | 🔴 KRITISCH 83.9/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>5e7d0cadc62e731f50aa… – Mirai | 🔴 KRITISCH 83.9/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [10500dbd4b5c1aa1ea56…](https://bazaar.abuse.ch/sample/10500dbd4b5c1aa1ea56330813df103624046f987f237f0771e928b1e91dd683/)

- **Familie:** Mirai
- **Erkannt von:** 23 von 73 Engines (31.5%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Backdoor.Linux.MIRAI.SMLBO20
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (23/73):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:Gafgyt-MV [Trj]` |
| AhnLab-V3 | `Linux/Mirai05.Exp` |
| Antiy-AVL | `Trojan[Backdoor]/Linux.Mirai` |
| Avast | `ELF:Gafgyt-MV [Trj]` |
| Avast-Mobile | `ELF:Mirai-BIK [Trj]` |
| Avira | `TR/LINUX.Gafgyt.MV` |
| ClamAV | `Unix.Trojan.Mirai-7138377-0` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.Mirai.9829` |
| ESET-NOD32 | `Linux/Mirai.BZK trojan` |
| F-Secure | `Trojan.TR/LINUX.Gafgyt.MV` |
| Google | `Detected` |
| Ikarus | `Trojan.Linux.Mirai` |
| Kaspersky | `HEUR:Backdoor.Linux.Mirai.b` |
| McAfeeD | `Trojan:Linux/Mirai.EQY` |
| Microsoft 🛡️ | `Backdoor:Linux/Gafgyt.P!MTB` |
| Rising | `Backdoor.Mirai/Linux!1.1402C (CLASSIC)` |
| Sangfor | `Suspicious.Linux.Save.a` |
| Tencent | `Backdoor.Linux.Mirai.wbc` |
| TrendMicro | `Backdoor.Linux.MIRAI.SMLBO20` |
| TrendMicro-HouseCall | `Backdoor.Linux.MIRAI.SMLBO20` |
| Varist | `E32/Mirai.DG.gen!Eldorado` |
| huorong | `Trojan/Linux.DDos.dz` |

### [d191e2168f775c47f676…](https://bazaar.abuse.ch/sample/d191e2168f775c47f676980469c8441e011e1614f71906345f2ecc29d803af98/)

- **Familie:** Mirai
- **Erkannt von:** 41 von 73 Engines (56.2%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Gen:Variant.Linux.Gafgyt.1
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Gen:Variant.Linux.Gafgyt.1`

**Erkennende Engines (41/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Gen:Variant.Linux.Gafgyt.1` |
| AVG | `ELF:Gafgyt-KS [Trj]` |
| Antiy-AVL | `Trojan[Backdoor]/Linux.Mirai` |
| Arcabit | `Trojan.Linux.Gafgyt.1` |
| Avast | `ELF:Gafgyt-KS [Trj]` |
| Avast-Mobile | `ELF:Gafgyt-KS [Trj]` |
| Avira | `EXP/ELF.Mirai.Z.A` |
| BitDefender 🛡️ | `Gen:Variant.Linux.Gafgyt.1` |
| CTX | `elf.unknown.gafgyt` |
| ClamAV | `Unix.Trojan.Mirai-9441505-0` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.Mirai.10808` |
| ESET-NOD32 | `Linux/Mirai.CVA trojan` |
| Elastic | `Linux.Trojan.Gafgyt` |
| Emsisoft | `Gen:Variant.Linux.Gafgyt.1 (B)` |
| F-Secure | `Exploit.EXP/ELF.Mirai.Z.A` |
| Fortinet | `ELF/Mirai.CVA!tr` |
| GData | `Gen:Variant.Linux.Gafgyt.1` |
| Google | `Detected` |
| Ikarus | `Linux.Bot` |
| Kaspersky | `HEUR:Backdoor.Linux.Mirai.cw` |
| MaxSecure | `Backdoor.WIN32.130121.Linux.Mirai.cw.YR` |
| McAfeeD | `Trojan:Linux/GenericY.BN` |
| MicroWorld-eScan | `Gen:Variant.Linux.Gafgyt.1` |
| Microsoft 🛡️ | `Backdoor:Linux/Mirai.E!xp` |
| Rising | `Backdoor.Mirai/Linux!1.1290D (CLASSIC)` |
| Sangfor | `Suspicious.Linux.Save.a` |
| SentinelOne | `Static AI - Malicious ELF` |
| Skyhigh | `Linux/Mirai-FROZ!8F779709F4CD` |
| Sophos | `Linux/DDoS-CIA` |
| Symantec | `Linux.Mirai` |
| Tencent | `Trojan.Linux.Mirai.zf` |
| TrellixENS | `Linux/Mirai-FROZ!8F779709F4CD` |
| TrendMicro | `Backdoor.Linux.BASHLITE.SMJC11` |
| TrendMicro-HouseCall | `Backdoor.Linux.BASHLITE.SMJC11` |
| VBA32 | `Trojan.Linux.Mirai.L32.422bb4` |
| VIPRE | `Gen:Variant.Linux.Gafgyt.1` |
| Varist | `E32/Mirai.AT.gen!Eldorado` |
| ZoneAlarm | `Linux/DDoS-CIA` |
| alibabacloud | `DDOS:Linux/Mirai` |
| huorong | `Trojan/Linux.Mirai.q!crit` |

### [3adf6383c4feefefd079…](https://bazaar.abuse.ch/sample/3adf6383c4feefefd079b643bab6ae77b590d2995f790c3162e8cc01040926c4/)

- **Familie:** Detected
- **Erkannt von:** 2 von 73 Engines (2.7%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** Detected
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (2/73):**

| Engine | Erkannter Name |
|--------|----------------|
| Google | `Detected` |
| Ikarus | `Backdoor.Linux.Mirai` |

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

- **elf** (44×)
- **Mirai** (27×)
- **exe** (25×)
- **Torii** (22×)
- **maas** (10×)
- **rat** (10×)
- **ps1** (10×)
- **PowerShell** (9×)
- **Prometei** (8×)
- **jevil** (7×)
- **jar** (7×)
- **signed** (6×)
- **Snowlight** (5×)
- **Gafgyt** (4×)
- **zip** (3×)

## Änderungen – 24h-Vergleich

- ↓ **unbekannt** -6 (60→54)
- ↑ **Mirai** +6 (20→26)
- ↑ **Prometei** +4 (4→8)
- neu: **Snowlight** (5)
- ↓ **CoinMiner** -2 (4→2)
- neu: **Gh0stRAT** (1)
- neu: **QuasarRAT** (1)
- neu: **Meterpreter** (1)
- neu: **Amadey** (1)
- neu: **Detected** (1)
- weg: **VShell** (war 6)

## Änderungen – 7d-Vergleich

- ↑ **unbekannt** +6 (48→54)
- ↑ **Mirai** +6 (20→26)
- ↑ **Prometei** +1 (7→8)
- ↑ **Snowlight** +4 (1→5)
- ↑ **CoinMiner** +1 (1→2)
- neu: **Gh0stRAT** (1)
- neu: **Meterpreter** (1)
- neu: **Amadey** (1)
- neu: **Detected** (1)
- weg: **SalatStealer** (war 2)
- weg: **VShell** (war 4)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 4.807 MB |
| σ Dateigröße | 17.198 MB |
| Ø Risiko-Score | 57.8/100 |
| Ø Klassifikations-Konfidenz | 60.2% |
| Samples mit VT | 4/101 |
| Samples mit MITRE | 30/101 |
| Eindeutige Familien | 11 |
| Eindeutige Tags | 56 |
| Unbekannte Familien | 8 (7.9%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 21:37 | [35ccdfbbda15…](https://bazaar.abuse.ch/sample/35ccdfbbda151909398670a681794b1b9fa69ebcdf86b686cf5a69c5d4e39cff/) | `zip` | unbekannt | 32.6 | – | – | 🌐SG |
| 21:34 | [3ce3fb9bbe12…](https://bazaar.abuse.ch/sample/3ce3fb9bbe1254293326431dac89601609dfb31e89609dc64c4a7ae8fe9aca88/) | `exe` | unbekannt | 38.9 | – | – | 🌐CA |
| 21:31 | [ac191040e3a3…](https://bazaar.abuse.ch/sample/ac191040e3a3233f796630f82162c719e0ad7485720628d7664f87259724a3e4/) | `exe` | unbekannt | 81.0 | – | – | 🇩🇪DE |
| 21:30 | [2c8a81897b86…](https://bazaar.abuse.ch/sample/2c8a81897b8608fa7cfe69350ea9892758e60dca342c2af429262194a63949e0/) | `exe` | unbekannt | 81.0 | – | – | 🇩🇪DE |
| 21:29 | [f89f12b79f9b…](https://bazaar.abuse.ch/sample/f89f12b79f9b76d6b825b02b78494615b7de4c3b3052d870d133e76f21b126de/) | `exe` | unbekannt | 81.0 | – | – | 🇩🇪DE |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 05.12.2026 21:47 UTC*