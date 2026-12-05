# MalwareBazaar – 05.12.2026 02:20 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `8c7f234429d2abf24af3…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **39** |
| Höchster Score | **89.1/100** – 89c9ff85a3f46f62… |
| Häufigste Familie | **unbekannt** (52x) |
| Häufigster Typ | **elf** (48x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 5 Samples |
| MITRE gemappt | 39 Samples |
| Ø Dateigröße | 1.10 MB (σ=1.63) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 48 | 47.5%  █████████ |
| `macho` | 25 | 24.8%  ████ |
| `exe` | 22 | 21.8%  ████ |
| `js` | 3 | 3.0%   |
| `zip` | 2 | 2.0%   |
| `gz` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 52 | 51.5% |
| 2 | Mirai | 28 | 27.7% |
| 3 | VShell | 12 | 11.9% |
| 4 | Prometei | 4 | 4.0% |
| 5 | njrat | 2 | 2.0% |
| 6 | Snowlight | 1 | 1.0% |
| 7 | ELF:MiraiDownloader-NP [Drp] | 1 | 1.0% |
| 8 | QuasarRAT | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Botnet/IoT | 37 | 36.6% | 90% |
| Andere / Unbekannt | 27 | 26.7% | 20% |
| Windows-Malware | 18 | 17.8% | 35% |
| Linux-Malware | 11 | 10.9% | 45% |
| Skript/Dropper | 3 | 3.0% | 35% |
| RAT | 3 | 3.0% | 95% |
| Trojaner | 1 | 1.0% | 65% |
| Loader | 1 | 1.0% | 75% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 39 | 38.6% |
| 🟠 HOCH | 3 | 3.0% |
| 🟡 MITTEL | 32 | 31.7% |
| 🟢 NIEDRIG | 27 | 26.7% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [89c9ff85a3f46f…](https://bazaar.abuse.ch/sample/89c9ff85a3f46f62e96dfcdf0ffaeb6ed9098095bf4a96d7083e5aa5d0b420b4/) | njrat | RAT | **89.1** | 🔴 KRITISCH | – | – | ? |
| [b6ee48d964e903…](https://bazaar.abuse.ch/sample/b6ee48d964e9031dc809b1d416f0fbb017db87a940e7ce9c8765444bdb4b4b0f/) | QuasarRAT | RAT | **88.9** | 🔴 KRITISCH | – | – | ? |
| [ea3bd7c6202760…](https://bazaar.abuse.ch/sample/ea3bd7c62027604a77f68f32b2956856af118b096ba1c0a9c1fea6d0bbe9e14c/) | Mirai | Botnet/IoT | **85.9** | 🔴 KRITISCH | 9.6% | ⚠️ KAUM ERKANNT | ✗ |
| [8597d82f4c8fdb…](https://bazaar.abuse.ch/sample/8597d82f4c8fdb9ea78cd807829aa1aaa0a70f583db04904d97ceb0bfebd11ef/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |
| [921d99fab1681d…](https://bazaar.abuse.ch/sample/921d99fab1681d01883997522393134ea18578158381dee53c99aca0bf72c97b/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |
| [c16494c0c8e3a4…](https://bazaar.abuse.ch/sample/c16494c0c8e3a496e2e69122dfdb928fd5e6674b8d8448198b8ea545cdf69bf9/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |
| [a359b2707d4b53…](https://bazaar.abuse.ch/sample/a359b2707d4b53211cb267ab21447db9cfa6dbd128f2d51ebe5d09f8d95d3d5d/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |
| [c4f2dda43968b5…](https://bazaar.abuse.ch/sample/c4f2dda43968b5af54a5fe029b4c4a7c3e6e4455bbad436718b55af8bbead7e9/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |
| [c1f83773e3dbab…](https://bazaar.abuse.ch/sample/c1f83773e3dbabe15c3325115199e0bd11125a12d0916df192693b3e396df5bc/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |
| [7685a60f811ad6…](https://bazaar.abuse.ch/sample/7685a60f811ad62d6aa2cc37c3e7a04a123dbe25bad72ccee4a0e83508e1d3c9/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.2% Erkennungsrate (6688/8238 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.0% | 23/25 |
| 2 | Microsoft 🛡️ | 81.2% | 6688/8238 |
| 3 | McAfee-GW-Edition | 80.0% | 4/5 |
| 4 | MAX | 80.0% | 8/10 |
| 5 | ESET-NOD32 | 77.5% | 6385/8238 |
| 6 | Kaspersky | 75.4% | 6209/8237 |
| 7 | Ad-Aware | 75.0% | 3/4 |
| 8 | Google | 71.3% | 5869/8234 |
| 9 | Rising | 68.7% | 5658/8238 |
| 10 | Varist | 66.1% | 5446/8233 |
| 11 | Tencent | 65.3% | 5235/8012 |
| 12 | Avast | 65.0% | 5352/8234 |
| 13 | AVG | 65.0% | 5352/8233 |
| 14 | McAfeeD | 61.2% | 5040/8230 |
| 15 | huorong | 61.1% | 5032/8230 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 82 | 81.2% |
| 🪟 Windows | 9 | 8.9% |
| 🍎 macOS | 6 | 5.9% |
| ❓ Unbekannt | 2 | 2.0% |
| 📦 Archiv | 2 | 2.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 97 | 96.0% |
| Drive-By / Exploit-Kit | 3 | 3.0% |
| MaaS-Loader | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🌐 MY | 35 | 34.7% |
| 2 | 🇦🇺 AU | 22 | 21.8% |
| 3 | 🇸🇬 SG | 19 | 18.8% |
| 4 | 🇺🇸 US | 15 | 14.9% |
| 5 | 🇩🇪 DE | 7 | 6.9% |
| 6 | 🇳🇱 NL | 1 | 1.0% |
| 7 | 🇫🇷 FR | 1 | 1.0% |
| 8 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 39 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 36 |
| Lateral Movement | 36 |
| Command and Control | 3 |
| Collection | 2 |
| Exfiltration | 1 |

<details><summary>89c9ff85a3f46f62e96d… – njrat | 🔴 KRITISCH 89.1/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>b6ee48d964e9031dc809… – QuasarRAT | 🔴 KRITISCH 88.9/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1219](https://attack.mitre.org/techniques/T1219/) | Remote Access Software |
| Exfiltration | [T1041](https://attack.mitre.org/techniques/T1041/) | Exfiltration Over C2 Channel |

</details>
<details><summary>ea3bd7c62027604a77f6… – Mirai | 🔴 KRITISCH 85.9/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>8597d82f4c8fdb9ea78c… – Mirai | 🔴 KRITISCH 84.2/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>921d99fab1681d018839… – Mirai | 🔴 KRITISCH 84.2/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [952663cbc92ebf005ebd…](https://bazaar.abuse.ch/sample/952663cbc92ebf005ebdd16b0bf918dfd6bbc30dba948badcb4f363396ccc96f/)

- **Familie:** Mirai
- **Erkannt von:** 28 von 73 Engines (38.4%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Linux/Mirai-FQVY!C1C8AEFF10A8
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (28/73):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:Mirai-BYX [Trj]` |
| AhnLab-V3 | `Linux/Mirai.Gen8` |
| Antiy-AVL | `Trojan[Backdoor]/Linux.Gafgyt` |
| Avast | `ELF:Mirai-BYX [Trj]` |
| Avast-Mobile | `ELF:Mirai-CJB [Trj]` |
| Avira | `EXP/ELF.Agent.J.8` |
| ClamAV | `Unix.Dropper.Mirai-7135939-0` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.Mirai.10621` |
| ESET-NOD32 | `Linux/Mirai.AT trojan` |
| F-Secure | `Exploit.EXP/ELF.Agent.J.8` |
| Fortinet | `Linux/Mirai.REAL!tr` |
| GData | `Linux.Trojan.Mirai.E` |
| Google | `Detected` |
| Ikarus | `Trojan.Linux.MiraiTR` |
| Kaspersky | `HEUR:Backdoor.Linux.Mirai.ba` |
| Microsoft 🛡️ | `Backdoor:Linux/Mirai.FC!MTB` |
| Rising | `Backdoor.Mirai/Linux!1.CDF5 (CLASSIC)` |
| Sangfor | `Suspicious.Linux.Save.a` |
| SentinelOne | `Static AI - Malicious ELF` |
| Skyhigh | `Linux/Mirai-FQVY!C1C8AEFF10A8` |
| Symantec | `Linux.Mirai!g2` |
| Tencent | `Backdoor.Linux.Mirai.wao` |
| TrellixENS | `Linux/Mirai-FQVY!C1C8AEFF10A8` |
| TrendMicro | `Backdoor.Linux.MIRAI.SMMR1` |
| TrendMicro-HouseCall | `Backdoor.Linux.MIRAI.SMMR1` |
| Varist | `E32/Mirai.N.gen!Camelot` |
| huorong | `Backdoor/Linux.Mirai.u` |

### [ea3bd7c62027604a77f6…](https://bazaar.abuse.ch/sample/ea3bd7c62027604a77f68f32b2956856af118b096ba1c0a9c1fea6d0bbe9e14c/)

- **Familie:** Mirai
- **Erkannt von:** 7 von 73 Engines (9.6%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** Unix.Dropper.Mirai-7135925-0
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (7/73):**

| Engine | Erkannter Name |
|--------|----------------|
| Antiy-AVL | `Trojan[Backdoor]/Linux.Mirai` |
| Avast-Mobile | `FileRepMalware [Hack]` |
| ClamAV | `Unix.Dropper.Mirai-7135925-0` |
| ESET-NOD32 | `Linux/Mirai.BNG trojan` |
| Microsoft 🛡️ | `Backdoor:Linux/Mirai.B` |
| Tencent | `Backdoor.Linux.Mirai.yay` |
| huorong | `Backdoor/Linux.Mirai.u` |

### [51b2b537d66b26dd2276…](https://bazaar.abuse.ch/sample/51b2b537d66b26dd22760cd9b74fa20d1676847ecbe585d2b81750bec5a289d9/)

- **Familie:** ELF:MiraiDownloader-NP [Drp]
- **Erkannt von:** 11 von 73 Engines (15.1%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:MiraiDownloader-NP [Drp]
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (11/73):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:MiraiDownloader-NP [Drp]` |
| Antiy-AVL | `Trojan[Backdoor]/Linux.Mirai` |
| Avast | `ELF:MiraiDownloader-NP [Drp]` |
| Avast-Mobile | `ELF:MiraiDownloader-PE [Drp]` |
| Avira | `DR/LINUX.MiraiDown.OQ` |
| Cynet | `Malicious (score: 99)` |
| ESET-NOD32 | `Linux/TrojanDownloader.Mirai.DH trojan` |
| F-Secure | `Dropper.DR/LINUX.MiraiDown.OQ` |
| Kaspersky | `HEUR:Trojan-Downloader.Linux.Mirai.d` |
| Microsoft 🛡️ | `Trojan:Script/Wacatac.C!ml` |
| huorong | `TrojanDownloader/Linux.Agent.ef` |

### [a7529f3a09d5aede1c4a…](https://bazaar.abuse.ch/sample/a7529f3a09d5aede1c4ab348d9e780a4b4f1ffa755b5f5d653f623d31b5317e6/)

- **Familie:** Prometei
- **Erkannt von:** 31 von 73 Engines (42.5%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Trojan.Linux.Prometei.118
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Trojan.Linux.Prometei.118`

**Erkennende Engines (31/73):**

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
| Microsoft 🛡️ | `Trojan:Linux/Coinminer.B` |
| Rising | `Backdoor.Prometei/Linux!1.DBE7 (CLASSIC)` |
| SentinelOne | `Static AI - Malicious ELF` |
| Skyhigh | `Prometei!72AEB1606FC1` |
| Tencent | `Backdoor.Linux.Prometei.c` |
| VIPRE | `Trojan.Linux.Prometei.118` |
| Varist | `E64/PrometeiS.C` |
| huorong | `Trojan/Prometei.c` |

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

- **elf** (49×)
- **VShell** (35×)
- **China** (29×)
- **macho** (25×)
- **dud** (22×)
- **exe** (21×)
- **Mirai** (20×)
- **mirai** (16×)
- **mips** (12×)
- **pe** (12×)
- **Torii** (7×)
- **arm** (6×)
- **AMOS** (6×)
- **ClickFix** (6×)
- **Foxveil** (6×)

## Änderungen – 24h-Vergleich

- ↑ **unbekannt** +2 (50→52)
- ↑ **Mirai** +12 (16→28)
- ↓ **VShell** -7 (19→12)
- ↑ **Prometei** +2 (2→4)
- ↑ **njrat** +1 (1→2)
- neu: **Snowlight** (1)
- neu: **ELF:MiraiDownloader-NP [Drp]** (1)
- neu: **QuasarRAT** (1)
- weg: **SalatStealer** (war 8)

## Änderungen – 7d-Vergleich

- ↑ **unbekannt** +5 (47→52)
- ↑ **Mirai** +10 (18→28)
- ↑ **VShell** +9 (3→12)
- ↓ **Prometei** -3 (7→4)
- ↑ **njrat** +1 (1→2)
- neu: **ELF:MiraiDownloader-NP [Drp]** (1)
- weg: **SalatStealer** (war 2)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 1.100 MB |
| σ Dateigröße | 1.628 MB |
| Ø Risiko-Score | 55.1/100 |
| Ø Klassifikations-Konfidenz | 54.7% |
| Samples mit VT | 5/101 |
| Samples mit MITRE | 39/101 |
| Eindeutige Familien | 8 |
| Eindeutige Tags | 37 |
| Unbekannte Familien | 27 (26.7%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 02:18 | [6e6b799c82ed…](https://bazaar.abuse.ch/sample/6e6b799c82ed49ba395187d737810311050b55334916be09799fe39dfbfb1369/) | `gz` | unbekannt | 32.7 | – | – | 🇩🇪DE |
| 02:17 | [117f40fd42c0…](https://bazaar.abuse.ch/sample/117f40fd42c05ea1c7b45ef2bb248065554a8264dd91710d59747a36d2f75dd5/) | `elf` | unbekannt | 43.3 | – | – | 🌐MY |
| 02:17 | [8e5dfc0de26d…](https://bazaar.abuse.ch/sample/8e5dfc0de26d9644a1af7651ebf81e38af5eb70372cf58e74fcac310f3a89038/) | `elf` | unbekannt | 43.3 | – | – | 🌐MY |
| 02:17 | [b5a2ca96fdef…](https://bazaar.abuse.ch/sample/b5a2ca96fdef90742ddb97b86c2f718441dd1d9f3a89bad737800eb91c35f0f9/) | `elf` | unbekannt | 43.3 | – | – | 🇺🇸US |
| 02:10 | [3796b87e210f…](https://bazaar.abuse.ch/sample/3796b87e210f26abd837326cf2a80bb4f15715000dcb94129443e6d22db4c958/) | `exe` | unbekannt | 39.0 | – | – | 🇺🇸US |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 05.12.2026 02:20 UTC*