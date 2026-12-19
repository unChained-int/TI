# MalwareBazaar – 19.12.2026 20:59 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `9052573ef6bc5a1d9b49…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **28** |
| Höchster Score | **89.0/100** – 93e090d4b9ebfb12… |
| Häufigste Familie | **unbekannt** (54x) |
| Häufigster Typ | **elf** (56x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 5 Samples |
| MITRE gemappt | 15 Samples |
| Ø Dateigröße | 5.08 MB (σ=7.60) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 56 | 55.4%  ███████████ |
| `exe` | 19 | 18.8%  ███ |
| `zip` | 11 | 10.9%  ██ |
| `sh` | 8 | 7.9%  █ |
| `apk` | 5 | 5.0%   |
| `ps1` | 1 | 1.0%   |
| `msi` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 54 | 53.5% |
| 2 | VisionBot | 19 | 18.8% |
| 3 | Mirai | 13 | 12.9% |
| 4 | Prometei | 9 | 8.9% |
| 5 | WARDENStealer | 1 | 1.0% |
| 6 | RemusStealer | 1 | 1.0% |
| 7 | NetSupport | 1 | 1.0% |
| 8 | BlankGrabber | 1 | 1.0% |
| 9 | njrat | 1 | 1.0% |
| 10 | Tofsee | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Linux-Malware | 41 | 40.6% | 45% |
| Andere / Unbekannt | 19 | 18.8% | 20% |
| Botnet/IoT | 13 | 12.9% | 95% |
| Windows-Malware | 11 | 10.9% | 35% |
| RAT | 7 | 6.9% | 81% |
| Infostealer | 6 | 5.9% | 75% |
| Trojaner | 4 | 4.0% | 68% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 28 | 27.7% |
| 🟠 HOCH | 3 | 3.0% |
| 🟡 MITTEL | 51 | 50.5% |
| 🟢 NIEDRIG | 19 | 18.8% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [93e090d4b9ebfb…](https://bazaar.abuse.ch/sample/93e090d4b9ebfb125f826ed92e704942c19f4d5a4cad10521e15ad4954c211cd/) | NetSupport | RAT | **89.0** | 🔴 KRITISCH | – | – | ? |
| [6cadb805f360d2…](https://bazaar.abuse.ch/sample/6cadb805f360d2b79a2ace1aa2273723db61c5cd2ddd721ebdc03f226c24a110/) | njrat | RAT | **87.7** | 🔴 KRITISCH | – | – | ? |
| [92a105a48ddbed…](https://bazaar.abuse.ch/sample/92a105a48ddbed5d1f7136c2711a6a2eb9afda2b9392df5ba131d0bcd2b2a0ae/) | Mirai | Botnet/IoT | **83.7** | 🔴 KRITISCH | – | – | ? |
| [3141ddd7799fae…](https://bazaar.abuse.ch/sample/3141ddd7799faeb0254fbcb27030f8e666019b316cfb14479586bc2e581cd254/) | Mirai | Botnet/IoT | **83.5** | 🔴 KRITISCH | – | – | ? |
| [fa853ea4c86cda…](https://bazaar.abuse.ch/sample/fa853ea4c86cda4bbbebff06c6c4b2b49ac5e0b1d43329fe9ce1ef23cea33a2c/) | Mirai | Botnet/IoT | **83.4** | 🔴 KRITISCH | – | – | ? |
| [c85b9ab6f37aed…](https://bazaar.abuse.ch/sample/c85b9ab6f37aedf0f57b52a613a1a53ffd9b36f5454b5ee5918301a21fc5aa28/) | unbekannt | Trojaner | **83.3** | 🔴 KRITISCH | – | – | ? |
| [3e75139ebcf3f1…](https://bazaar.abuse.ch/sample/3e75139ebcf3f16e0e2d233dec8045d153b76a5ba0e426fab97a1eb00d17d795/) | Mirai | Botnet/IoT | **83.2** | 🔴 KRITISCH | – | – | ? |
| [81ef2bb8e78956…](https://bazaar.abuse.ch/sample/81ef2bb8e78956108f76fc04c27fa0ddce108a0f39a1644e0f54a715200d2e81/) | Mirai | Botnet/IoT | **83.2** | 🔴 KRITISCH | – | – | ? |
| [177d349a9a03cd…](https://bazaar.abuse.ch/sample/177d349a9a03cdf08798cc9f94adec53e004ef53eda30843e5d69114b7ff41f0/) | Mirai | Botnet/IoT | **83.2** | 🔴 KRITISCH | – | – | ? |
| [c728b53513820b…](https://bazaar.abuse.ch/sample/c728b53513820b4e879cc42954ee6722c65072645313ed1cad24646868151946/) | Mirai | Botnet/IoT | **83.2** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.0% Erkennungsrate (6792/8385 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.0% | 6792/8385 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.4% | 6494/8385 |
| 6 | Kaspersky | 75.1% | 6295/8384 |
| 7 | Ad-Aware | 75.0% | 3/4 |
| 8 | Google | 71.2% | 5970/8381 |
| 9 | Rising | 68.6% | 5754/8385 |
| 10 | Varist | 66.1% | 5536/8380 |
| 11 | Tencent | 65.2% | 5317/8159 |
| 12 | Avast | 64.7% | 5422/8381 |
| 13 | AVG | 64.7% | 5422/8380 |
| 14 | Tamiza | 63.0% | 58/92 |
| 15 | huorong | 61.1% | 5121/8376 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 68 | 67.3% |
| 🪟 Windows | 21 | 20.8% |
| 📦 Archiv | 7 | 6.9% |
| 🤖 Android | 5 | 5.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 94 | 93.1% |
| APK-Sideloading | 5 | 5.0% |
| MaaS-Loader | 1 | 1.0% |
| Trojanisierte Software | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 60 | 59.4% |
| 2 | 🇳🇱 NL | 13 | 12.9% |
| 3 | 🇺🇸 US | 12 | 11.9% |
| 4 | 🇫🇷 FR | 8 | 7.9% |
| 5 | 🇨🇭 CH | 5 | 5.0% |
| 6 | 🌐 LT | 2 | 2.0% |
| 7 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 15 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 13 |
| Lateral Movement | 13 |
| Command and Control | 2 |
| Collection | 2 |

<details><summary>93e090d4b9ebfb125f82… – NetSupport | 🔴 KRITISCH 89.0/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1219](https://attack.mitre.org/techniques/T1219/) | Remote Access Software |
| Collection | [T1113](https://attack.mitre.org/techniques/T1113/) | Screen Capture |

</details>
<details><summary>6cadb805f360d2b79a2a… – njrat | 🔴 KRITISCH 87.7/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>92a105a48ddbed5d1f71… – Mirai | 🔴 KRITISCH 83.7/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>3141ddd7799faeb0254f… – Mirai | 🔴 KRITISCH 83.5/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>fa853ea4c86cda4bbbeb… – Mirai | 🔴 KRITISCH 83.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [6d2d7117e998c20265f2…](https://bazaar.abuse.ch/sample/6d2d7117e998c20265f2218ace42111ee554232af8298f86d79dab84cbc584c5/)

- **Familie:** VisionBot
- **Erkannt von:** 7 von 73 Engines (9.6%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** Linux/DDoS.Agent.JR trojan
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (7/73):**

| Engine | Erkannter Name |
|--------|----------------|
| DrWeb | `Linux.BackDoor.Vision.161` |
| ESET-NOD32 | `Linux/DDoS.Agent.JR trojan` |
| Kaspersky | `HEUR:Trojan.Linux.Agent.zb` |
| Microsoft 🛡️ | `Trojan:Script/Wacatac.C!ml` |
| Rising | `Backdoor.Mirai/Linux!1.14E0C (CLASSIC)` |
| Tamiza | `Trojan:Linux/IotBotnet.T3` |
| huorong | `Trojan/Linux.Mirai.kx` |

### [178c3e68b015a32f4a1b…](https://bazaar.abuse.ch/sample/178c3e68b015a32f4a1b90accb4cdc4fdb796bbcdc46249dcace5e661420f60e/)

- **Familie:** unbekannt
- **Erkannt von:** 0 von 73 Engines (0.0%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** –
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

### [d1640ec4883084a91020…](https://bazaar.abuse.ch/sample/d1640ec4883084a9102096684aff1ed060a25474e596b2c4de04c40d1259504b/)

- **Familie:** VisionBot
- **Erkannt von:** 14 von 73 Engines (19.2%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:Agent-EDA [Trj]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (14/73):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:Agent-EDA [Trj]` |
| Avast | `ELF:Agent-EDA [Trj]` |
| Avast-Mobile | `FileRepMalware [Trj]` |
| Avira | `TR/LINUX.Agent.EDA` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.BackDoor.Vision.161` |
| F-Secure | `Trojan.TR/LINUX.Agent.EDA` |
| Kaspersky | `HEUR:Trojan.Linux.Agent.zb` |
| Kingsoft | `Linux.Trojan.Agent.zb` |
| Microsoft 🛡️ | `Trojan:Script/Wacatac.B!ml` |
| Rising | `Backdoor.Mirai/Linux!1.14E0C (CLASSIC)` |
| Tamiza | `Trojan:Linux/IotBotnet.T3` |
| Tencent | `Trojan.Linux.Sudan.aqvra` |
| huorong | `Trojan/Linux.Mirai.kx` |

### [8d6465d02a393f975bd3…](https://bazaar.abuse.ch/sample/8d6465d02a393f975bd3a44c7e5f7a08b1c62bd573a09a3a98afe889229ab49e/)

- **Familie:** BlankGrabber
- **Erkannt von:** 54 von 73 Engines (74.0%)
- **Erkennungsqualität:** ✅ GUT ERKANNT
- **Häufigster Name:** Gen:Variant.Application.FCA.3351
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Gen:Variant.Application.FCA.3351`

**Erkennende Engines (54/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Gen:Variant.Application.FCA.3351` |
| AVG | `Win32:Agent-BDOJ [Trj]` |
| AhnLab-V3 | `Trojan/Win.Lazy.R758180` |
| Antiy-AVL | `Trojan/Win32.Leonem` |
| Arcabit | `Trojan.Application.FCA.DD17` |
| Avast | `Win32:Agent-BDOJ [Trj]` |
| Avira | `TR/Crypt.FKM.Gen` |
| BitDefender 🛡️ | `Gen:Variant.Application.FCA.3351` |
| CTX | `exe.unknown.generic` |
| ClamAV | `Win.Malware.Tedy-10036920-0` |
| CrowdStrike | `win/malicious_confidence_100% (W)` |
| Cylance | `Unsafe` |
| Cynet | `Malicious (score: 99)` |
| DeepInstinct | `MALICIOUS` |
| DrWeb | `Python.Muldrop.18` |
| ESET-NOD32 | `Win64/Packed.PyInstaller.P suspicious application` |
| Elastic | `malicious (high confidence)` |
| Emsisoft | `Gen:Variant.Application.FCA.3351 (B)` |
| F-Secure | `Trojan.TR/Crypt.FKM.Gen` |
| Fortinet | `Python/Blank.C!tr` |
| GData | `Gen:Variant.Application.FCA.3351` |
| Google | `Detected` |
| Gridinsoft | `Trojan.Heur!.00002033` |
| Ikarus | `Trojan.Python.SLoader` |
| K7AntiVirus | `Trojan ( 005c34b91 )` |
| K7GW | `Trojan ( 005c34b91 )` |
| Kaspersky | `Trojan-Spy.Win32.Agent.dffz` |
| Kingsoft | `Win32.Trojan-Spy.Agent.dffz` |
| Lionic | `Virus.Win32.VB.tt2t` |
| Malwarebytes | `Spyware.BlankGrabber` |
| MaxSecure | `Trojan.Malware.684947023.susgen` |
| McAfeeD | `Trojan:Win/InfoStealer.AB` |
| MicroWorld-eScan | `Gen:Variant.Application.FCA.3351` |
| Microsoft 🛡️ | `Trojan:Win32/Leonem!rfn` |
| NANO-Antivirus | `Trojan.Win64.FCA.lgmbcf` |
| Paloalto | `generic.ml` |
| Panda | `Trj/CI.A` |
| Rising | `Spyware.Agent/PYC!1.EA8F (CLOUD)` |
| SentinelOne | `Static AI - Malicious PE` |
| Skyhigh | `BehavesLike.Win64.Dropper.wc` |
| Sophos | `Troj/PyAgent-CF` |
| Symantec | `Trojan.Gen.MBT` |
| Tamiza | `Dropper:Python/Znyonm.A` |
| Tencent | `Trojan.Python.Agent.16001322` |
| TrellixENS | `Artemis!BDFFCB9BEB2E` |
| TrendMicro | `Trojan.Win32.LEONEM.USBLL926` |
| TrendMicro-HouseCall | `Trojan.Win32.LEONEM.USBLL926` |
| VBA32 | `TrojanSpy.Agent` |
| VIPRE | `Gen:Variant.Application.FCA.3351` |
| Varist | `W64/Agent.KWB.gen!Eldorado` |
| VirIT | `Trojan.Win64.GenX.JNA` |
| ZoneAlarm | `Troj/PyAgent-CF` |
| alibabacloud | `Trojan[spy]:Win/Lazy.AZM2XJC` |
| huorong | `TrojanSpy/Python.Stealer.d` |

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

- **elf** (60×)
- **exe** (18×)
- **VisionBot** (17×)
- **honeypot** (16×)
- **upx-dec** (13×)
- **upx** (13×)
- **zip** (9×)
- **Prometei** (9×)
- **sh** (8×)
- **Mirai** (8×)
- **archive** (5×)
- **apk** (5×)
- **TAJAPPS** (5×)
- **telnet** (4×)
- **cowrie** (4×)

## Änderungen – 24h-Vergleich

- ↑ **unbekannt** +10 (44→54)
- ↑ **VisionBot** +9 (10→19)
- ↓ **Mirai** -6 (19→13)
- ↑ **Prometei** +4 (5→9)
- ↓ **WARDENStealer** -1 (2→1)
- neu: **NetSupport** (1)
- neu: **BlankGrabber** (1)
- weg: **CoinMiner** (war 2)
- weg: **Snowlight** (war 5)
- weg: **ValleyRAT** (war 2)

## Änderungen – 7d-Vergleich

- ↑ **unbekannt** +1 (53→54)
- ↑ **VisionBot** +9 (10→19)
- ↓ **Mirai** -8 (21→13)
- ↑ **Prometei** +4 (5→9)
- neu: **NetSupport** (1)
- neu: **BlankGrabber** (1)
- weg: **Snowlight** (war 2)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 5.083 MB |
| σ Dateigröße | 7.603 MB |
| Ø Risiko-Score | 51.5/100 |
| Ø Klassifikations-Konfidenz | 50.8% |
| Samples mit VT | 5/101 |
| Samples mit MITRE | 15/101 |
| Eindeutige Familien | 10 |
| Eindeutige Tags | 39 |
| Unbekannte Familien | 19 (18.8%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 20:40 | [938420782347…](https://bazaar.abuse.ch/sample/93842078234755f7816589453636cf60609732b41f0904b91dde07fa8cf5fa19/) | `exe` | unbekannt | 38.8 | – | – | 🇩🇪DE |
| 20:39 | [16516e458dca…](https://bazaar.abuse.ch/sample/16516e458dca0dff7560edb86c4494503a3fb6f2a515ca34d0779cc08938359b/) | `exe` | unbekannt | 38.8 | – | – | 🇩🇪DE |
| 20:37 | [020c23e10440…](https://bazaar.abuse.ch/sample/020c23e10440206d96ce10a578510f743fe4d71b003a2b8fa0c22b5ea7ed5b9c/) | `exe` | WARDENStealer | 81.9 | – | – | 🇩🇪DE |
| 20:35 | [c85b9ab6f37a…](https://bazaar.abuse.ch/sample/c85b9ab6f37aedf0f57b52a613a1a53ffd9b36f5454b5ee5918301a21fc5aa28/) | `ps1` | unbekannt | 83.3 | – | – | 🇩🇪DE |
| 20:35 | [c3e84fa8b8f9…](https://bazaar.abuse.ch/sample/c3e84fa8b8f97eb1caa0e45a45cb0e5bb3e09cacb00eea77a9deecf316938904/) | `zip` | unbekannt | 32.4 | – | – | 🌐CH |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 19.12.2026 20:59 UTC*