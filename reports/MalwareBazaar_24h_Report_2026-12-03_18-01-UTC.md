# MalwareBazaar – 03.12.2026 18:01 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `8c7f234429d2abf24af3…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **55** |
| Höchster Score | **96.3/100** – c9cfbbb8420e614b… |
| Häufigste Familie | **Mirai** (45x) |
| Häufigster Typ | **elf** (63x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 5 Samples |
| MITRE gemappt | 47 Samples |
| Ø Dateigröße | 3.12 MB (σ=11.74) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 63 | 62.4%  ████████████ |
| `sh` | 10 | 9.9%  █ |
| `exe` | 9 | 8.9%  █ |
| `zip` | 8 | 7.9%  █ |
| `js` | 4 | 4.0%   |
| `apk` | 1 | 1.0%   |
| `jar` | 1 | 1.0%   |
| `msi` | 1 | 1.0%   |
| `ps1` | 1 | 1.0%   |
| `arj` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | Mirai | 45 | 44.6% |
| 2 | unbekannt | 34 | 33.7% |
| 3 | Moobot | 6 | 5.9% |
| 4 | Gafgyt | 4 | 4.0% |
| 5 | AgentTesla | 3 | 3.0% |
| 6 | AsyncRAT | 1 | 1.0% |
| 7 | Malicious (score: 99) | 1 | 1.0% |
| 8 | Malcode!gen | 1 | 1.0% |
| 9 | VIPKeylogger | 1 | 1.0% |
| 10 | DarkCoreRAT | 1 | 1.0% |
| 11 | WARDENStealer | 1 | 1.0% |
| 12 | Tofsee | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Botnet/IoT | 49 | 48.5% | 95% |
| Linux-Malware | 19 | 18.8% | 45% |
| Andere / Unbekannt | 16 | 15.8% | 20% |
| Windows-Malware | 7 | 6.9% | 35% |
| RAT | 3 | 3.0% | 88% |
| Skript/Dropper | 1 | 1.0% | 35% |
| Loader | 1 | 1.0% | 75% |
| Trojaner | 1 | 1.0% | 65% |
| Spyware | 1 | 1.0% | 75% |
| Infostealer | 1 | 1.0% | 75% |
| Maldoc | 1 | 1.0% | 35% |
| Ransomware | 1 | 1.0% | 95% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 55 | 54.5% |
| 🟠 HOCH | 3 | 3.0% |
| 🟡 MITTEL | 28 | 27.7% |
| 🟢 NIEDRIG | 15 | 14.9% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [c9cfbbb8420e61…](https://bazaar.abuse.ch/sample/c9cfbbb8420e614bfbcaad7148be9ca40fe92e202f216b1330cda2ed13a81ea6/) | WannaCry | Ransomware | **96.3** | 🔴 KRITISCH | – | – | ? |
| [ab82314758c26b…](https://bazaar.abuse.ch/sample/ab82314758c26b54895f3749b90b676c568e5d816846c7f02cec19c74b7e4992/) | AsyncRAT | RAT | **89.6** | 🔴 KRITISCH | – | – | ? |
| [727e57bbaf8720…](https://bazaar.abuse.ch/sample/727e57bbaf8720688723a2fe4c32c31dd70fa1c72ef47d8a380444e50f0db46a/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |
| [c5d10f2a74d5a7…](https://bazaar.abuse.ch/sample/c5d10f2a74d5a7fdc511cf483ab45b9ba2add17b32f23d3a4d22172101a8f3d6/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |
| [5c0ff968f682ea…](https://bazaar.abuse.ch/sample/5c0ff968f682ea2018d9c1a5022bb945bc426f4c6ba2d18e876d41f31f51252f/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |
| [33e0d93bd7a9fd…](https://bazaar.abuse.ch/sample/33e0d93bd7a9fd80095a877e77e6c52136794019e18cdf8628ef46bbc6f2e037/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |
| [30e9b489a4cde6…](https://bazaar.abuse.ch/sample/30e9b489a4cde699ce0831f89d2af2e0c91b9b5c61cb33f3038d8be3aefee839/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |
| [5489be2571cb27…](https://bazaar.abuse.ch/sample/5489be2571cb2702e9cd0094be438d35b047d0ca6d7aeb7330c28c56e01cb9db/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |
| [66f94a2066e3fa…](https://bazaar.abuse.ch/sample/66f94a2066e3fa47f3e539182cdfc28ed08aeea89cfd6b17e319bdfa73c453fb/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |
| [39c0ff174f56e0…](https://bazaar.abuse.ch/sample/39c0ff174f56e0c2e607caa8ea4c1479b149425ccf9af00f47acb4a3448706d9/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.2% Erkennungsrate (6674/8223 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.0% | 23/25 |
| 2 | Microsoft 🛡️ | 81.2% | 6674/8223 |
| 3 | McAfee-GW-Edition | 80.0% | 4/5 |
| 4 | MAX | 80.0% | 8/10 |
| 5 | ESET-NOD32 | 77.5% | 6372/8223 |
| 6 | Kaspersky | 75.4% | 6196/8222 |
| 7 | Ad-Aware | 75.0% | 3/4 |
| 8 | Google | 71.3% | 5857/8219 |
| 9 | Rising | 68.7% | 5646/8223 |
| 10 | Varist | 66.1% | 5434/8218 |
| 11 | Tencent | 65.3% | 5223/7997 |
| 12 | Avast | 65.0% | 5342/8219 |
| 13 | AVG | 65.0% | 5342/8218 |
| 14 | McAfeeD | 61.2% | 5029/8215 |
| 15 | huorong | 61.1% | 5018/8215 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 73 | 72.3% |
| 🪟 Windows | 11 | 10.9% |
| 📦 Archiv | 8 | 7.9% |
| ❓ Unbekannt | 6 | 5.9% |
| 🤖 Android | 2 | 2.0% |
| 📄 Dokument | 1 | 1.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 92 | 91.1% |
| Drive-By / Exploit-Kit | 4 | 4.0% |
| MaaS-Loader | 1 | 1.0% |
| APK-Sideloading | 1 | 1.0% |
| Trojanisierte Software | 1 | 1.0% |
| Phishing / E-Mail-Anhang | 1 | 1.0% |
| Exploit / N-Day | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 29 | 28.7% |
| 2 | 🇺🇸 US | 23 | 22.8% |
| 3 | 🇦🇹 AT | 18 | 17.8% |
| 4 | 🇳🇱 NL | 9 | 8.9% |
| 5 | 🇫🇷 FR | 8 | 7.9% |
| 6 | 🇸🇬 SG | 7 | 6.9% |
| 7 | 🇭🇺 HU | 5 | 5.0% |
| 8 | 🇨🇿 CZ | 1 | 1.0% |
| 9 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 47 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 45 |
| Lateral Movement | 45 |
| Command and Control | 2 |
| Execution | 1 |
| Collection | 1 |

<details><summary>ab82314758c26b54895f… – AsyncRAT | 🔴 KRITISCH 89.6/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Execution | [T1059](https://attack.mitre.org/techniques/T1059/) | Command and Scripting Interpreter |

</details>
<details><summary>727e57bbaf8720688723… – Mirai | 🔴 KRITISCH 84.2/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>c5d10f2a74d5a7fdc511… – Mirai | 🔴 KRITISCH 84.2/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>5c0ff968f682ea2018d9… – Mirai | 🔴 KRITISCH 84.2/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [d77eb6becb3966856d0d…](https://bazaar.abuse.ch/sample/d77eb6becb3966856d0d84dad8e199532cfe6844385a665540bef3b7fa68abf8/)

- **Familie:** Malicious (score: 99)
- **Erkannt von:** 3 von 73 Engines (4.1%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** Malicious (score: 99)
- **VT-Reputation:** -1
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (3/73):**

| Engine | Erkannter Name |
|--------|----------------|
| Avira | `TR/Malware` |
| Cynet | `Malicious (score: 99)` |
| ESET-NOD32 | `MSIL/Riskware.Nizlo.A application` |

### [6c45370100579158860c…](https://bazaar.abuse.ch/sample/6c45370100579158860c9c3aba021e6aba2a0810f43a568382a0d749e78ea0fc/)

- **Familie:** Malcode!gen
- **Erkannt von:** 2 von 73 Engines (2.7%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** Scr.Malcode!gen
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (2/73):**

| Engine | Erkannter Name |
|--------|----------------|
| Microsoft 🛡️ | `Trojan:Script/Wacatac.B!ml` |
| Symantec | `Scr.Malcode!gen` |

### [00ab1eaf02aa374b9bae…](https://bazaar.abuse.ch/sample/00ab1eaf02aa374b9baed9d3665954e440c0d99cbe6d2fe6d1d1d380399fdbb9/)

- **Familie:** unbekannt
- **Erkannt von:** 0 von 73 Engines (0.0%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** –
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

### [426b8bed0b4d3610a5e6…](https://bazaar.abuse.ch/sample/426b8bed0b4d3610a5e6db5cf12f4fe359cf6b2a6b469c63656d4853159f8953/)

- **Familie:** unbekannt
- **Erkannt von:** 0 von 73 Engines (0.0%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** –
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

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

- **Mirai** (43×)
- **elf** (36×)
- **Hajime** (10×)
- **zip** (8×)
- **upx-dec** (8×)
- **upx** (7×)
- **Torii** (7×)
- **exe** (6×)
- **contains-pe** (6×)
- **Moobot** (6×)
- **Gafgyt** (5×)
- **js** (4×)
- **honeypot** (4×)
- **sh** (4×)
- **AgentTesla** (3×)

## Änderungen – 24h-Vergleich

- Noch keine 24h-Daten verfügbar.

## Änderungen – 7d-Vergleich

- ↑ **Mirai** +28 (17→45)
- ↓ **unbekannt** -12 (46→34)
- neu: **Moobot** (6)
- neu: **Gafgyt** (4)
- ↑ **AgentTesla** +2 (1→3)
- neu: **Malicious (score: 99)** (1)
- neu: **Malcode!gen** (1)
- neu: **VIPKeylogger** (1)
- neu: **DarkCoreRAT** (1)
- weg: **CatStorm** (war 2)
- weg: **Prometei** (war 9)
- weg: **Snowlight** (war 2)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 3.118 MB |
| σ Dateigröße | 11.737 MB |
| Ø Risiko-Score | 63.5/100 |
| Ø Klassifikations-Konfidenz | 67.3% |
| Samples mit VT | 5/101 |
| Samples mit MITRE | 47/101 |
| Eindeutige Familien | 14 |
| Eindeutige Tags | 45 |
| Unbekannte Familien | 16 (15.8%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 17:56 | [cf6e06631cba…](https://bazaar.abuse.ch/sample/cf6e06631cba0e605866af05381626dcbc8aa4335bfae1aea695da58017a28de/) | `zip` | unbekannt | 32.7 | – | – | 🌐HU |
| 17:55 | [b6f5b8800ffa…](https://bazaar.abuse.ch/sample/b6f5b8800ffa82385a0b010e189b9e96e974b9fbb43d647496a7f67a832ae7dd/) | `exe` | unbekannt | 39.0 | – | – | 🌐CZ |
| 17:55 | [b9cfc59ad724…](https://bazaar.abuse.ch/sample/b9cfc59ad7247e99b39854e56a58d58b6c55e0b49848ccc775b79f7a58570e33/) | `js` | unbekannt | 39.0 | – | – | 🇺🇸US |
| 17:46 | [ab82314758c2…](https://bazaar.abuse.ch/sample/ab82314758c26b54895f3749b90b676c568e5d816846c7f02cec19c74b7e4992/) | `js` | AsyncRAT | 89.6 | – | – | 🌐HU |
| 17:40 | [b4af6914c049…](https://bazaar.abuse.ch/sample/b4af6914c049a7186f4911a01d22cf60baa99a9b43e6cf8fdb777317f62033db/) | `exe` | unbekannt | 38.8 | – | – | 🌐HU |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 03.12.2026 18:01 UTC*