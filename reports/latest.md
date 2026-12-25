# MalwareBazaar – 25.12.2026 13:18 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `93ef52eef6e78c673491…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **52** |
| Höchster Score | **84.5/100** – 1301d36091782782… |
| Häufigste Familie | **unbekannt** (48x) |
| Häufigster Typ | **elf** (64x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 3 Samples |
| MITRE gemappt | 51 Samples |
| Ø Dateigröße | 2.85 MB (σ=7.36) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 64 | 63.4%  ████████████ |
| `exe` | 18 | 17.8%  ███ |
| `sh` | 9 | 8.9%  █ |
| `zip` | 4 | 4.0%   |
| `apk` | 4 | 4.0%   |
| `js` | 1 | 1.0%   |
| `img` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 48 | 47.5% |
| 2 | Mirai | 44 | 43.6% |
| 3 | CoinMiner | 2 | 2.0% |
| 4 | B!ml | 1 | 1.0% |
| 5 | Mozi | 1 | 1.0% |
| 6 | Hajime | 1 | 1.0% |
| 7 | Gafgyt | 1 | 1.0% |
| 8 | Prometei | 1 | 1.0% |
| 9 | Arechclient2 | 1 | 1.0% |
| 10 | njrat | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Botnet/IoT | 46 | 45.5% | 95% |
| Linux-Malware | 15 | 14.9% | 45% |
| Windows-Malware | 12 | 11.9% | 35% |
| Cryptominer | 8 | 7.9% | 75% |
| Loader | 7 | 6.9% | 75% |
| Andere / Unbekannt | 4 | 4.0% | 20% |
| RAT | 4 | 4.0% | 80% |
| Android-Malware | 3 | 3.0% | 45% |
| Trojaner | 1 | 1.0% | 65% |
| Infostealer | 1 | 1.0% | 75% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 52 | 51.5% |
| 🟠 HOCH | 15 | 14.9% |
| 🟡 MITTEL | 30 | 29.7% |
| 🟢 NIEDRIG | 4 | 4.0% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [1301d360917827…](https://bazaar.abuse.ch/sample/1301d36091782782b0501901dcbd7b0536c583705b7a36481c245eca0081910a/) | Mirai | Botnet/IoT | **84.5** | 🔴 KRITISCH | – | – | ? |
| [620bdf2c26c18b…](https://bazaar.abuse.ch/sample/620bdf2c26c18b112b8872b16745d0218cf4c42934e2ec990a9600274b2757c5/) | Mirai | Botnet/IoT | **84.5** | 🔴 KRITISCH | – | – | ? |
| [7e867b9f03bbdc…](https://bazaar.abuse.ch/sample/7e867b9f03bbdca181a9ab3861aee5f458d73f122ab1eb6ddf538bac3f8ac3f9/) | Mirai | Botnet/IoT | **84.5** | 🔴 KRITISCH | – | – | ? |
| [16fb56ef01a3b5…](https://bazaar.abuse.ch/sample/16fb56ef01a3b56de3fcfd3d6751aa9e7e523df2a7dccfea58c0ccf0741997e4/) | Mirai | Botnet/IoT | **84.3** | 🔴 KRITISCH | – | – | ? |
| [638acd01545465…](https://bazaar.abuse.ch/sample/638acd0154546542b1309b1f6892849012eac06f35148bf5debd49c0faa6ab69/) | B!ml | Trojaner | **84.3** | 🔴 KRITISCH | 2.7% | ⚠️ KAUM ERKANNT | ✗ |
| [f167ce89ef75e0…](https://bazaar.abuse.ch/sample/f167ce89ef75e0e91c0cf6f803a10631bc6c0599bb994933f962fcbf43308309/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |
| [0abb65d71fc5cc…](https://bazaar.abuse.ch/sample/0abb65d71fc5cc49d6331f8a7a0eb1867459adc93cf634231e59722dceaef411/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |
| [ee3e67de0d3326…](https://bazaar.abuse.ch/sample/ee3e67de0d3326bb6ab7de0ca0077fa31eec0cc5c2948e79a9603f156832d259/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |
| [52d693edf0242f…](https://bazaar.abuse.ch/sample/52d693edf0242f6fcfb1320e63433cb9056314c423457509d23da64b321eb131/) | Mirai | Botnet/IoT | **84.1** | 🔴 KRITISCH | – | – | ? |
| [1c6da363669aeb…](https://bazaar.abuse.ch/sample/1c6da363669aeb89cf63abf5bd0ab5071fb4f68cfa53935edbe9679fd4534417/) | Mirai | Botnet/IoT | **83.9** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.0% Erkennungsrate (6860/8466 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.0% | 6860/8466 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.5% | 6557/8466 |
| 6 | Ad-Aware | 75.0% | 3/4 |
| 7 | Kaspersky | 74.8% | 6335/8465 |
| 8 | Google | 71.3% | 6030/8462 |
| 9 | Rising | 68.6% | 5810/8466 |
| 10 | Varist | 66.0% | 5588/8461 |
| 11 | Tencent | 65.0% | 5358/8240 |
| 12 | Avast | 64.7% | 5471/8462 |
| 13 | AVG | 64.7% | 5471/8461 |
| 14 | Tamiza | 63.7% | 109/171 |
| 15 | huorong | 61.1% | 5171/8457 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 74 | 73.3% |
| 🪟 Windows | 18 | 17.8% |
| 📦 Archiv | 4 | 4.0% |
| 🤖 Android | 4 | 4.0% |
| ❓ Unbekannt | 1 | 1.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 91 | 90.1% |
| MaaS-Loader | 4 | 4.0% |
| APK-Sideloading | 3 | 3.0% |
| Drive-By / Exploit-Kit | 1 | 1.0% |
| Exploit / N-Day | 1 | 1.0% |
| Trojanisierte Software | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 72 | 71.3% |
| 2 | 🇳🇱 NL | 8 | 7.9% |
| 3 | 🇺🇸 US | 8 | 7.9% |
| 4 | 🇫🇷 FR | 4 | 4.0% |
| 5 | 🇯🇵 JP | 3 | 3.0% |
| 6 | 🌐 RS | 2 | 2.0% |
| 7 | 🇨🇭 CH | 1 | 1.0% |
| 8 | 🇨🇿 CZ | 1 | 1.0% |
| 9 | 🌐 EG | 1 | 1.0% |
| 10 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 51 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 45 |
| Lateral Movement | 45 |
| Impact | 6 |
| Command and Control | 1 |
| Collection | 1 |

<details><summary>1301d36091782782b050… – Mirai | 🔴 KRITISCH 84.5/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>620bdf2c26c18b112b88… – Mirai | 🔴 KRITISCH 84.5/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>7e867b9f03bbdca181a9… – Mirai | 🔴 KRITISCH 84.5/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>16fb56ef01a3b56de3fc… – Mirai | 🔴 KRITISCH 84.3/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [638acd0154546542b130…](https://bazaar.abuse.ch/sample/638acd0154546542b1309b1f6892849012eac06f35148bf5debd49c0faa6ab69/)

- **Familie:** B!ml
- **Erkannt von:** 2 von 74 Engines (2.7%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** Trojan:Script/Wacatac.B!ml
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (2/74):**

| Engine | Erkannter Name |
|--------|----------------|
| Microsoft 🛡️ | `Trojan:Script/Wacatac.B!ml` |
| Tamiza | `Trojan:Linux/IotBotnet.T3` |

### [3cba5b75668b99e46d1f…](https://bazaar.abuse.ch/sample/3cba5b75668b99e46d1f23c7bfcf4e280f5ad0f67ebdde570413d30e11078bb0/)

- **Familie:** Mirai
- **Erkannt von:** 33 von 74 Engines (44.6%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** LINUX/Mirai-FRS!75B1E140CDD8
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (33/74):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:Hajime-R [Trj]` |
| AhnLab-V3 | `Linux/Mirai.Gen8` |
| Antiy-AVL | `Trojan[Backdoor]/Linux.Mirai` |
| Avast | `ELF:Hajime-R [Trj]` |
| Avast-Mobile | `ELF:Mirai-CJB [Trj]` |
| Avira | `EXP/ELF.Mirai.Z.A` |
| ClamAV | `Unix.Dropper.Mirai-7135890-0` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.Mirai.9829` |
| ESET-NOD32 | `Linux/Mirai.BC trojan` |
| Elastic | `Linux.Trojan.Gafgyt` |
| F-Secure | `Exploit.EXP/ELF.Mirai.Z.A` |
| Fortinet | `ELF/UNSTABLE.REAL!tr.botnet` |
| Google | `Detected` |
| Ikarus | `Trojan.Linux.Gafgyt` |
| Kaspersky | `HEUR:Backdoor.Linux.Mirai.cw` |
| MaxSecure | `Backdoor.WIN32.130121.Linux.Mirai.cw.YR` |
| McAfeeD | `Trojan:Linux/Mirai.ERC` |
| Microsoft 🛡️ | `Backdoor:Linux/Mirai.FS!MTB` |
| Rising | `Backdoor.Gafgyt/Linux!1.12AC3 (CLASSIC)` |
| SentinelOne | `Static AI - Malicious ELF` |
| Skyhigh | `LINUX/Mirai-FRS!75B1E140CDD8` |
| Sophos | `Linux/DDoS-CI` |
| Symantec | `Linux.Mirai` |
| Tamiza | `Trojan:Linux/MiraiXorTable.T3` |
| Tencent | `Backdoor.Linux.Mirai.waz` |
| TrellixENS | `LINUX/Mirai-FRS!75B1E140CDD8` |
| TrendMicro | `Backdoor.Linux.GAFGYT.SMMR2` |
| TrendMicro-HouseCall | `Backdoor.Linux.GAFGYT.SMMR2` |
| Varist | `E32/Mirai.EN.gen!Camelot` |
| ZoneAlarm | `Linux/DDoS-CI` |
| alibabacloud | `DDOS:Linux/Mirai` |
| huorong | `Backdoor/Linux.Mirai.y` |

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
- **Mirai** (39×)
- **exe** (17×)
- **Torii** (10×)
- **sh** (9×)
- **CoinMiner** (9×)
- **NemesIIS** (9×)
- **CVE-2026-142748** (8×)
- **honeypot** (7×)
- **mirai** (6×)
- **xmrig** (6×)
- **apk** (4×)
- **cowrie** (4×)
- **ssh** (4×)
- **loader** (3×)

## Änderungen – 24h-Vergleich

- ↓ **unbekannt** -18 (66→48)
- ↑ **Mirai** +30 (14→44)
- ↑ **CoinMiner** +1 (1→2)
- neu: **B!ml** (1)
- neu: **Mozi** (1)
- neu: **Hajime** (1)
- ↓ **Gafgyt** -1 (2→1)
- ↓ **Prometei** -7 (8→1)
- neu: **Arechclient2** (1)

## Änderungen – 7d-Vergleich

- ↑ **unbekannt** +2 (46→48)
- ↑ **Mirai** +14 (30→44)
- ↑ **CoinMiner** +1 (1→2)
- neu: **B!ml** (1)
- neu: **Mozi** (1)
- neu: **Gafgyt** (1)
- ↓ **Prometei** -5 (6→1)
- neu: **Arechclient2** (1)
- weg: **VisionBot** (war 5)
- weg: **FunStealer** (war 3)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 2.854 MB |
| σ Dateigröße | 7.356 MB |
| Ø Risiko-Score | 65.8/100 |
| Ø Klassifikations-Konfidenz | 71.9% |
| Samples mit VT | 3/101 |
| Samples mit MITRE | 51/101 |
| Eindeutige Familien | 10 |
| Eindeutige Tags | 48 |
| Unbekannte Familien | 4 (4.0%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 13:12 | [79097fb593d1…](https://bazaar.abuse.ch/sample/79097fb593d146590fd7f12506e3de4f0a6ef054a28c5e08e0511713266e1bf6/) | `zip` | unbekannt | 75.0 | – | – | 🌐CH |
| 13:12 | [1301d3609178…](https://bazaar.abuse.ch/sample/1301d36091782782b0501901dcbd7b0536c583705b7a36481c245eca0081910a/) | `elf` | Mirai | 84.5 | – | – | 🇩🇪DE |
| 13:12 | [620bdf2c26c1…](https://bazaar.abuse.ch/sample/620bdf2c26c18b112b8872b16745d0218cf4c42934e2ec990a9600274b2757c5/) | `elf` | Mirai | 84.5 | – | – | 🇩🇪DE |
| 13:12 | [7e867b9f03bb…](https://bazaar.abuse.ch/sample/7e867b9f03bbdca181a9ab3861aee5f458d73f122ab1eb6ddf538bac3f8ac3f9/) | `elf` | Mirai | 84.5 | – | – | 🇩🇪DE |
| 12:59 | [8f5d2b302b7d…](https://bazaar.abuse.ch/sample/8f5d2b302b7d480280f64a6b06bbda8b8661b44de293934c3c24818cbaed342e/) | `elf` | unbekannt | 43.1 | – | – | 🇳🇱NL |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 25.12.2026 13:18 UTC*