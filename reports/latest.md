# MalwareBazaar – 30.12.2026 13:51 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `93ef52eef6e78c673491…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **56** |
| Höchster Score | **94.0/100** – 550c70f472930b05… |
| Häufigste Familie | **unbekannt** (53x) |
| Häufigster Typ | **elf** (55x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 4 Samples |
| MITRE gemappt | 36 Samples |
| Ø Dateigröße | 6.85 MB (σ=11.96) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 55 | 54.5%  ██████████ |
| `apk` | 21 | 20.8%  ████ |
| `exe` | 15 | 14.9%  ██ |
| `sh` | 2 | 2.0%   |
| `php` | 2 | 2.0%   |
| `zip` | 1 | 1.0%   |
| `jar` | 1 | 1.0%   |
| `gz` | 1 | 1.0%   |
| `dll` | 1 | 1.0%   |
| `pdf` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 53 | 52.5% |
| 2 | Mirai | 35 | 34.7% |
| 3 | VShell | 3 | 3.0% |
| 4 | Meterpreter | 2 | 2.0% |
| 5 | CoinMiner | 2 | 2.0% |
| 6 | SilentNet | 1 | 1.0% |
| 7 | Prometei | 1 | 1.0% |
| 8 | Sliver | 1 | 1.0% |
| 9 | PGBSLoader | 1 | 1.0% |
| 10 | B!ml | 1 | 1.0% |
| 11 | njrat | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Botnet/IoT | 35 | 34.7% | 95% |
| RAT | 19 | 18.8% | 76% |
| Linux-Malware | 18 | 17.8% | 45% |
| Windows-Malware | 12 | 11.9% | 35% |
| Andere / Unbekannt | 7 | 6.9% | 20% |
| Android-Malware | 3 | 3.0% | 45% |
| Cryptominer | 2 | 2.0% | 75% |
| Infostealer | 1 | 1.0% | 75% |
| Post-Exploitation | 1 | 1.0% | 95% |
| Maldoc | 1 | 1.0% | 35% |
| Loader | 1 | 1.0% | 75% |
| Trojaner | 1 | 1.0% | 65% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 56 | 55.4% |
| 🟠 HOCH | 4 | 4.0% |
| 🟡 MITTEL | 34 | 33.7% |
| 🟢 NIEDRIG | 7 | 6.9% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [550c70f472930b…](https://bazaar.abuse.ch/sample/550c70f472930b05a63a758c30715dd41d193f300736212fac4443bd3d23d172/) | Sliver | Post-Exploitat | **94.0** | 🔴 KRITISCH | – | – | ? |
| [221f961ac6841a…](https://bazaar.abuse.ch/sample/221f961ac6841acefd14e9207e440fca20d03503a36df479ce1b6fd532115c75/) | Mirai | Botnet/IoT | **84.3** | 🔴 KRITISCH | – | – | ? |
| [730e96804d64f7…](https://bazaar.abuse.ch/sample/730e96804d64f73051989c9a44a68105555f1cb31896d2186145d7939e0d6f35/) | Mirai | Botnet/IoT | **84.3** | 🔴 KRITISCH | – | – | ? |
| [4f7d92c9f0bc7c…](https://bazaar.abuse.ch/sample/4f7d92c9f0bc7cc97ab25e4f4ce18cd294b2159b8e0b0dcb64d57e4746edc918/) | Mirai | Botnet/IoT | **84.3** | 🔴 KRITISCH | – | – | ? |
| [4bc910afce944b…](https://bazaar.abuse.ch/sample/4bc910afce944b4de054240f3bd1350955a62f999a32de04131cfaf4b364cbe6/) | Mirai | Botnet/IoT | **84.3** | 🔴 KRITISCH | – | – | ? |
| [45def83c5852c0…](https://bazaar.abuse.ch/sample/45def83c5852c00e9afaab86ffeedb61a83f18f9992f29e5d1f33f5ac01d5f5b/) | Mirai | Botnet/IoT | **84.1** | 🔴 KRITISCH | 16.2% | 🟡 SCHWACH ERKANNT | ✗ |
| [38899c038ddc1e…](https://bazaar.abuse.ch/sample/38899c038ddc1e7246379fd9cff432cb5a8566016aabfd50f5da29a7b2941146/) | Mirai | Botnet/IoT | **84.0** | 🔴 KRITISCH | – | – | ? |
| [c005abb3a28e12…](https://bazaar.abuse.ch/sample/c005abb3a28e12ba971a1841ad7f6eb8233646dc69e8b6c110e5a84cd4551789/) | Mirai | Botnet/IoT | **84.0** | 🔴 KRITISCH | – | – | ? |
| [986f017917bbaf…](https://bazaar.abuse.ch/sample/986f017917bbaff5d0be8c52109e46747fd0c805c62c46047b6965d0cc57e4b0/) | Mirai | Botnet/IoT | **84.0** | 🔴 KRITISCH | – | – | ? |
| [173e9d43955de7…](https://bazaar.abuse.ch/sample/173e9d43955de7e1b65b655fcd2da4834cb6b92cb65e370365aead3cf5f85a8d/) | Mirai | Botnet/IoT | **83.9** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.0% Erkennungsrate (6917/8543 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.0% | 6917/8543 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.3% | 6608/8543 |
| 6 | Ad-Aware | 75.0% | 3/4 |
| 7 | Kaspersky | 74.7% | 6380/8542 |
| 8 | Google | 71.3% | 6085/8539 |
| 9 | Rising | 68.5% | 5856/8543 |
| 10 | Tamiza | 68.2% | 167/245 |
| 11 | Varist | 65.9% | 5629/8538 |
| 12 | Tencent | 64.9% | 5401/8317 |
| 13 | Avast | 64.6% | 5519/8539 |
| 14 | AVG | 64.6% | 5519/8538 |
| 15 | huorong | 61.2% | 5219/8534 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 58 | 57.4% |
| 🤖 Android | 21 | 20.8% |
| 🪟 Windows | 15 | 14.9% |
| 📦 Archiv | 3 | 3.0% |
| 🌐 Web | 2 | 2.0% |
| ❓ Unbekannt | 1 | 1.0% |
| 📄 Dokument | 1 | 1.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 78 | 77.2% |
| APK-Sideloading | 21 | 20.8% |
| Phishing / E-Mail-Anhang | 1 | 1.0% |
| MaaS-Loader | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇺🇸 US | 48 | 47.5% |
| 2 | 🇩🇪 DE | 32 | 31.7% |
| 3 | 🌐 SK | 6 | 5.9% |
| 4 | 🇭🇺 HU | 5 | 5.0% |
| 5 | 🌐 IE | 4 | 4.0% |
| 6 | 🇨🇿 CZ | 3 | 3.0% |
| 7 | 🇧🇷 BR | 1 | 1.0% |
| 8 | 🇫🇷 FR | 1 | 1.0% |
| 9 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 36 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 35 |
| Lateral Movement | 35 |
| Command and Control | 1 |
| Collection | 1 |

<details><summary>221f961ac6841acefd14… – Mirai | 🔴 KRITISCH 84.3/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>730e96804d64f7305198… – Mirai | 🔴 KRITISCH 84.3/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>4f7d92c9f0bc7cc97ab2… – Mirai | 🔴 KRITISCH 84.3/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>4bc910afce944b4de054… – Mirai | 🔴 KRITISCH 84.3/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [45def83c5852c00e9afa…](https://bazaar.abuse.ch/sample/45def83c5852c00e9afaab86ffeedb61a83f18f9992f29e5d1f33f5ac01d5f5b/)

- **Familie:** Mirai
- **Erkannt von:** 12 von 74 Engines (16.2%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:Agent-END [Trj]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (12/74):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:Agent-END [Trj]` |
| Avast | `ELF:Agent-END [Trj]` |
| Avast-Mobile | `FileRepMalware [Trj]` |
| Avira | `TR/LINUX.Agent.END` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.BackDoor.Armada.1` |
| ESET-NOD32 | `Linux/Rootkit.Agent.IT trojan` |
| F-Secure | `Trojan.TR/LINUX.Agent.END` |
| Kaspersky | `HEUR:Trojan.Linux.Agent.vj` |
| Lionic | `Trojan.ELF.Mirai.4!c` |
| Rising | `Backdoor.Mirai/Linux!1.142AC (CLASSIC)` |
| huorong | `Trojan/Linux.Mirai.jm` |

### [3179f4df5b6ab5324ad6…](https://bazaar.abuse.ch/sample/3179f4df5b6ab5324ad69f0c4264593095c8cf8bc8655c7199785ef8e97cef9c/)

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
| Avast-Mobile | `FileRepMalware [Trj]` |
| Avira | `TR/LINUX.Mirai.SJ` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.Mirai.10201` |
| ESET-NOD32 | `Linux/Mirai_AGen.AIH trojan` |
| Elastic | `Linux.Trojan.Mirai` |
| F-Secure | `Trojan.TR/LINUX.Mirai.SJ` |
| Fortinet | `ELF/Mirai_AGen.AIH!tr` |
| Google | `Detected` |
| Ikarus | `Backdoor.Linux.Mirai` |
| Lionic | `Trojan.ELF.Mirai.4!c` |
| SentinelOne | `Static AI - Malicious ELF` |
| Tamiza | `Backdoor:Linux/Gafgyt.B` |
| Tencent | `OB:Trojan.Linux.Mirai-agen.uzgra` |
| alibabacloud | `DDOS:Linux/Mirai` |
| huorong | `Trojan/Linux.Mirai.pd` |

### [df8a338d3fdcb52582ad…](https://bazaar.abuse.ch/sample/df8a338d3fdcb52582ade1478ee3606ac8170f583b8171180906de1ee8ab88c2/)

- **Familie:** B!ml
- **Erkannt von:** 1 von 74 Engines (1.4%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** Trojan:Script/Wacatac.B!ml
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (1/74):**

| Engine | Erkannter Name |
|--------|----------------|
| Microsoft 🛡️ | `Trojan:Script/Wacatac.B!ml` |

### [93ef52eef6e78c673491…](https://bazaar.abuse.ch/sample/93ef52eef6e78c673491e3decdf35a93371a8fdbcfe95815980eef4a64e80440/) ⭐ **WOCHEN-SAMPLE**

- **Familie:** njrat
- **Erkannt von:** 62 von 74 Engines (83.8%)
- **Erkennungsqualität:** ✅ GUT ERKANNT
- **Häufigster Name:** IL:Trojan.Bladabindi.6
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `IL:Trojan.Bladabindi.6`

**Erkennende Engines (62/74):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `IL:Trojan.Bladabindi.6` |
| APEX | `Malicious` |
| AVG | `Win32:MalwareX-gen [Klg]` |
| AhnLab-V3 | `Malware/Win.Reputation.R816169` |
| Antiy-AVL | `Trojan/MSIL.Bladabindi` |
| Arcabit | `IL:Trojan.Bladabindi.6` |
| Avast | `Win32:MalwareX-gen [Klg]` |
| Avira | `TR/Dropper.Gen` |
| BitDefender 🛡️ | `IL:Trojan.Bladabindi.6` |
| Bkav | `W32.Malware.803B3CCC` |
| CAT-QuickHeal | `Trojan.MsilFC.S26036257` |
| CTX | `exe.trojan.bladabindi` |
| ClamAV | `Win.Packed.njRAT-7445143-0` |
| CrowdStrike | `win/malicious_confidence_100% (W)` |
| Cylance | `Unsafe` |
| DeepInstinct | `MALICIOUS` |
| DrWeb | `BackDoor.BladabindiNET.10` |
| ESET-NOD32 | `MSIL/Bladabindi.AZ trojan` |
| Elastic | `malicious (high confidence)` |
| Emsisoft | `IL:Trojan.Bladabindi.6 (B)` |
| F-Secure | `Trojan.TR/Dropper.Gen` |
| Fortinet | `MSIL/MALD2.F963!tr` |
| GData | `IL:Trojan.Bladabindi.6` |
| Google | `Detected` |
| Gridinsoft | `Ransom.Win32.Bladabindi.sa` |
| Ikarus | `Gen.MSIL.Krypt` |
| K7AntiVirus | `Trojan ( 700000201 )` |
| K7GW | `Trojan ( 700000201 )` |
| Kaspersky | `HEUR:Trojan-Spy.MSIL.KeyLogger.gen` |
| Kingsoft | `MSIL.Trojan-Spy.KeyLogger.gen` |
| Lionic | `Trojan.Win32.Bladabindi.l!c` |
| Malwarebytes | `Trojan.MalPack` |
| MaxSecure | `Trojan.W32.251126.NjRAT.c.swat.YR` |
| McAfeeD | `Trojan:Win/Bladabindi.EBA` |
| MicroWorld-eScan | `IL:Trojan.Bladabindi.6` |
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
| VIPRE | `IL:Trojan.Bladabindi.6` |
| Varist | `W32/Bladabindi.HK.gen!Eldorado` |
| ViRobot | `Trojan.Win.Z.Bladabindi.21504.EIT` |
| VirIT | `Trojan.Win32.MSIL_Heur.A` |
| Webroot | `W32.Malware.gen` |
| Zillya | `Trojan.Bladabindi.Win32.194814` |
| ZoneAlarm | `Troj/MSIL-TMU` |
| alibabacloud | `Trojan:MSIL/Bladabindi.HTZ2XJC` |
| huorong | `Trojan/MSIL.Agent.q` |


## Top Tags

- **elf** (45×)
- **honeypot** (25×)
- **Mirai** (21×)
- **apk** (21×)
- **TAJAPPS** (21×)
- **Torii** (19×)
- **mirai** (14×)
- **cowrie** (13×)
- **signed** (11×)
- **RatHat** (10×)
- **exe** (9×)
- **GhostBatRAT** (8×)
- **pikachi** (8×)
- **LBG1** (5×)
- **mips** (5×)

## Änderungen – 24h-Vergleich

- ↓ **unbekannt** -2 (55→53)
- ↑ **Mirai** +3 (32→35)
- neu: **VShell** (3)
- neu: **Meterpreter** (2)
- ↑ **CoinMiner** +1 (1→2)
- neu: **SilentNet** (1)
- ↓ **Prometei** -2 (3→1)
- neu: **Sliver** (1)
- neu: **PGBSLoader** (1)
- neu: **B!ml** (1)
- weg: **Snowlight** (war 2)

## Änderungen – 7d-Vergleich

- ↑ **unbekannt** +3 (50→53)
- neu: **VShell** (3)
- neu: **Meterpreter** (2)
- ↑ **CoinMiner** +1 (1→2)
- neu: **SilentNet** (1)
- ↓ **Prometei** -4 (5→1)
- neu: **Sliver** (1)
- neu: **PGBSLoader** (1)
- neu: **B!ml** (1)
- weg: **Snowlight** (war 2)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 6.851 MB |
| σ Dateigröße | 11.956 MB |
| Ø Risiko-Score | 64.1/100 |
| Ø Klassifikations-Konfidenz | 67.0% |
| Samples mit VT | 4/101 |
| Samples mit MITRE | 36/101 |
| Eindeutige Familien | 11 |
| Eindeutige Tags | 48 |
| Unbekannte Familien | 7 (6.9%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 13:38 | [485076cd0022…](https://bazaar.abuse.ch/sample/485076cd0022c30df9cde226f8748fabe3b21fa3bf04aa03e6827c5052073092/) | `elf` | unbekannt | 43.2 | – | – | 🌐HU |
| 13:37 | [221f961ac684…](https://bazaar.abuse.ch/sample/221f961ac6841acefd14e9207e440fca20d03503a36df479ce1b6fd532115c75/) | `elf` | Mirai | 84.3 | – | – | 🇩🇪DE |
| 13:34 | [08cf4792f94e…](https://bazaar.abuse.ch/sample/08cf4792f94eb68bef8f9b7b8746fd1a0349937a54b0b746e442ac8ace57b831/) | `elf` | unbekannt | 43.1 | – | – | 🇺🇸US |
| 13:34 | [bcb339eba61d…](https://bazaar.abuse.ch/sample/bcb339eba61ddd0ad9ddde8e78c4a539df3af86cf010ad8f9c1a7ac7730ccd4d/) | `zip` | unbekannt | 32.5 | – | – | 🌐HU |
| 13:33 | [730e96804d64…](https://bazaar.abuse.ch/sample/730e96804d64f73051989c9a44a68105555f1cb31896d2186145d7939e0d6f35/) | `elf` | Mirai | 84.3 | – | – | 🇩🇪DE |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 30.12.2026 13:51 UTC*