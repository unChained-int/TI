# MalwareBazaar – 17.12.2026 18:52 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `9052573ef6bc5a1d9b49…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **16** |
| Höchster Score | **87.5/100** – 7a40e022dac6c3c2… |
| Häufigste Familie | **unbekannt** (79x) |
| Häufigster Typ | **exe** (35x) |
| Hauptplattform | **Windows** |
| VT-angereichert | 5 Samples |
| MITRE gemappt | 5 Samples |
| Ø Dateigröße | 3.79 MB (σ=10.46) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `exe` | 35 | 34.7%  ██████ |
| `elf` | 34 | 33.7%  ██████ |
| `js` | 15 | 14.9%  ██ |
| `ps1` | 8 | 7.9%  █ |
| `zip` | 2 | 2.0%   |
| `sh` | 2 | 2.0%   |
| `macho` | 1 | 1.0%   |
| `msi` | 1 | 1.0%   |
| `lnk` | 1 | 1.0%   |
| `dll` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 79 | 78.2% |
| 2 | SalatStealer | 4 | 4.0% |
| 3 | RemusStealer | 3 | 3.0% |
| 4 | Mirai | 3 | 3.0% |
| 5 | VisionBot | 2 | 2.0% |
| 6 | Meterpreter | 1 | 1.0% |
| 7 | SolarisLoader | 1 | 1.0% |
| 8 | Prometei | 1 | 1.0% |
| 9 | ValleyRAT | 1 | 1.0% |
| 10 | Win64:MalwareX-gen [Pws] | 1 | 1.0% |
| 11 | Hajime | 1 | 1.0% |
| 12 | RustyStealer | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Linux-Malware | 31 | 30.7% | 45% |
| Skript/Dropper | 24 | 23.8% | 35% |
| Windows-Malware | 23 | 22.8% | 35% |
| Infostealer | 11 | 10.9% | 75% |
| Andere / Unbekannt | 4 | 4.0% | 20% |
| RAT | 3 | 3.0% | 78% |
| Botnet/IoT | 3 | 3.0% | 95% |
| Loader | 1 | 1.0% | 75% |
| Trojaner | 1 | 1.0% | 65% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 16 | 15.8% |
| 🟠 HOCH | 4 | 4.0% |
| 🟡 MITTEL | 77 | 76.2% |
| 🟢 NIEDRIG | 4 | 4.0% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [7a40e022dac6c3…](https://bazaar.abuse.ch/sample/7a40e022dac6c3c2a19587e7073feb4c51a56cc8e17cef75d17771ddd7c87010/) | AsyncRAT | RAT | **87.5** | 🔴 KRITISCH | – | – | ? |
| [770ab03d1e696b…](https://bazaar.abuse.ch/sample/770ab03d1e696b002a94dd8dcd6ecfdd4cc1c6c45b8a0e7efc582c8ebc198868/) | Mirai | Botnet/IoT | **83.3** | 🔴 KRITISCH | – | – | ? |
| [0dfc64ed7eac61…](https://bazaar.abuse.ch/sample/0dfc64ed7eac61c72aa09c577dbd85ee77b1f13e6c93063bf4f1f3bb2a6a61cd/) | Mirai | Botnet/IoT | **82.8** | 🔴 KRITISCH | – | – | ? |
| [bd0dc12b5f0925…](https://bazaar.abuse.ch/sample/bd0dc12b5f0925fe3cf13c1ef68d07d0f61cc91bf0107f99c7955db85d36faa2/) | Mirai | Botnet/IoT | **82.7** | 🔴 KRITISCH | – | – | ? |
| [789d2093287aec…](https://bazaar.abuse.ch/sample/789d2093287aec7854a0fb56980ba7a7890ffa289354c56784e698f42ec9ff6e/) | unbekannt | Infostealer | **82.2** | 🔴 KRITISCH | – | – | ? |
| [f91147399437df…](https://bazaar.abuse.ch/sample/f91147399437df776b5f95850f379d41e693cafcbdc78a8069e81f43563a2309/) | SalatStealer | Infostealer | **81.8** | 🔴 KRITISCH | – | – | ? |
| [da0437dffb8e3c…](https://bazaar.abuse.ch/sample/da0437dffb8e3cf607632829e90caf8dc88a7bf3417f45136439f149e2363fad/) | SalatStealer | Infostealer | **81.8** | 🔴 KRITISCH | – | – | ? |
| [da59af18398295…](https://bazaar.abuse.ch/sample/da59af18398295e04abd97cfd50d691df01e1610f6cde583ecf913746f1d8494/) | RemusStealer | Infostealer | **81.4** | 🔴 KRITISCH | – | – | ? |
| [4209832b51190e…](https://bazaar.abuse.ch/sample/4209832b51190ecd3effd54ccc4e500acb7762845e51aec609b7df0042cba9f9/) | RemusStealer | Infostealer | **81.4** | 🔴 KRITISCH | – | – | ? |
| [ff21aeadab812f…](https://bazaar.abuse.ch/sample/ff21aeadab812f3e87370d05a421df5f58a2ef47ac2f26c2eff3ab15fcc32183/) | RemusStealer | Infostealer | **81.4** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.0% Erkennungsrate (6760/8343 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.0% | 6760/8343 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.4% | 6461/8343 |
| 6 | Kaspersky | 75.2% | 6274/8342 |
| 7 | Ad-Aware | 75.0% | 3/4 |
| 8 | Google | 71.2% | 5939/8339 |
| 9 | Rising | 68.6% | 5720/8343 |
| 10 | Varist | 66.1% | 5509/8338 |
| 11 | Tencent | 65.2% | 5296/8117 |
| 12 | AVG | 64.8% | 5399/8338 |
| 13 | Avast | 64.7% | 5399/8339 |
| 14 | huorong | 61.2% | 5100/8334 |
| 15 | McAfeeD | 61.0% | 5086/8335 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🪟 Windows | 46 | 45.5% |
| 🐧 Linux | 36 | 35.6% |
| ❓ Unbekannt | 15 | 14.9% |
| 📦 Archiv | 3 | 3.0% |
| 🍎 macOS | 1 | 1.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 84 | 83.2% |
| Drive-By / Exploit-Kit | 15 | 14.9% |
| MaaS-Loader | 1 | 1.0% |
| Trojanisierte Software | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇺🇸 US | 43 | 42.6% |
| 2 | 🇫🇷 FR | 28 | 27.7% |
| 3 | 🇩🇪 DE | 19 | 18.8% |
| 4 | 🇳🇱 NL | 3 | 3.0% |
| 5 | 🌐 LT | 2 | 2.0% |
| 6 | 🇭🇺 HU | 2 | 2.0% |
| 7 | 🇨🇭 CH | 2 | 2.0% |
| 8 | 🇦🇹 AT | 1 | 1.0% |
| 9 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 5 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 3 |
| Lateral Movement | 3 |
| Credential Access | 1 |
| Collection | 1 |
| Exfiltration | 1 |
| Command and Control | 1 |
| Execution | 1 |

<details><summary>7a40e022dac6c3c2a195… – AsyncRAT | 🔴 KRITISCH 87.5/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Execution | [T1059](https://attack.mitre.org/techniques/T1059/) | Command and Scripting Interpreter |

</details>
<details><summary>770ab03d1e696b002a94… – Mirai | 🔴 KRITISCH 83.3/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>0dfc64ed7eac61c72aa0… – Mirai | 🔴 KRITISCH 82.8/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>bd0dc12b5f0925fe3cf1… – Mirai | 🔴 KRITISCH 82.7/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [a91d31b6448050eb74bd…](https://bazaar.abuse.ch/sample/a91d31b6448050eb74bdda09906b65116b822ce0dfd12659d2b94f7d4a61c020/)

- **Familie:** Win64:MalwareX-gen [Pws]
- **Erkannt von:** 19 von 73 Engines (26.0%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Win64:MalwareX-gen [Pws]
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (19/73):**

| Engine | Erkannter Name |
|--------|----------------|
| APEX | `Malicious` |
| AVG | `Win64:MalwareX-gen [Pws]` |
| AhnLab-V3 | `Infostealer/Win.Lzveil.R815201` |
| Avast | `Win64:MalwareX-gen [Pws]` |
| Avira | `TR/W64.MalwareX` |
| CrowdStrike | `win/malicious_confidence_60% (D)` |
| Cylance | `Unsafe` |
| Cynet | `Malicious (score: 99)` |
| DeepInstinct | `MALICIOUS` |
| Elastic | `malicious (high confidence)` |
| F-Secure | `Trojan.TR/W64.MalwareX` |
| Kaspersky | `UDS:Trojan-PSW.Win64.Warden` |
| Rising | `Trojan.Kryptik@AI.86 (RDML:XRd9X0rYH7kuD9V/t5jadA)` |
| Sangfor | `Trojan.Win32.Save.a` |
| SentinelOne | `Static AI - Suspicious PE` |
| Symantec | `ML.Attribute.HighConfidence` |
| Tamiza | `ML:Win64/Generic.T5` |
| Tencent | `Trojan.Win64.Shellcoderunner.16009525` |
| Varist | `W64/Agent.NRC.gen!Eldorado` |

### [7ba909ff095d90a27a9f…](https://bazaar.abuse.ch/sample/7ba909ff095d90a27a9f661a300df342febac5e121d7f683ea51cc2a83028878/)

- **Familie:** unbekannt
- **Erkannt von:** 0 von 1 Engines (0.0%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** –
- **VT-Reputation:** 0
- **Microsoft Defender:** ? (nicht in diesem VT-Scan)

### [6f4e4725f449e4aa5235…](https://bazaar.abuse.ch/sample/6f4e4725f449e4aa5235635c577b4678a7f78ed3746fd94af6486ad582560703/)

- **Familie:** malicious (moderate confidence
- **Erkannt von:** 15 von 73 Engines (20.5%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** malicious (moderate confidence)
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (15/73):**

| Engine | Erkannter Name |
|--------|----------------|
| APEX | `Malicious` |
| Avira | `TR/Dropper.Gen` |
| CrowdStrike | `win/malicious_confidence_90% (D)` |
| Cylance | `Unsafe` |
| Elastic | `malicious (moderate confidence)` |
| F-Secure | `Trojan.TR/Dropper.Gen` |
| Google | `Detected` |
| Kingsoft | `malware.kb.c.941` |
| Malwarebytes | `MachineLearning/Anomalous.100%` |
| McAfeeD | `Real Protect-LS!F870D2C42ECF` |
| Sangfor | `Suspicious.Win32.Save.a` |
| SentinelOne | `Static AI - Suspicious PE` |
| Sophos | `Generic ML PUA (PUA)` |
| Tamiza | `ML:MSIL/Generic.T5` |
| Varist | `W32/MSIL_Troj.IA.gen!Eldorado` |

### [ec455f6f53bd3403728e…](https://bazaar.abuse.ch/sample/ec455f6f53bd3403728ec5c753e6f54fe438da1407606310596f2d12103d2eed/)

- **Familie:** SalatStealer
- **Erkannt von:** 50 von 73 Engines (68.5%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Gen:Variant.Stealer.2177
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Gen:Variant.Stealer.2177`

**Erkennende Engines (50/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Gen:Variant.Stealer.2177` |
| APEX | `Malicious` |
| AVG | `Win64:Evo-gen [Trj]` |
| AhnLab-V3 | `Malware/Win.MalwareX-gen.R803785` |
| Antiy-AVL | `Trojan[PSW]/Win64.Coins` |
| Arcabit | `Trojan.Stealer.D881` |
| Avast | `Win64:Evo-gen [Trj]` |
| Avira | `TR/W64.Evo` |
| BitDefender 🛡️ | `Gen:Variant.Stealer.2177` |
| CTX | `exe.spyware.generic` |
| CrowdStrike | `win/malicious_confidence_100% (W)` |
| Cylance | `Unsafe` |
| Cynet | `Malicious (score: 99)` |
| DeepInstinct | `MALICIOUS` |
| DrWeb | `Trojan.Siggen37.922` |
| ESET-NOD32 | `Win64/GenKryptik.HWTU trojan` |
| Elastic | `malicious (moderate confidence)` |
| Emsisoft | `Gen:Variant.Stealer.2177 (B)` |
| F-Secure | `Trojan.TR/W64.Evo` |
| Fortinet | `W64/MALD2.C357!tr` |
| GData | `Gen:Variant.Stealer.2177` |
| Google | `Detected` |
| Ikarus | `Trojan.Win64.Krypt` |
| K7AntiVirus | `Password-Stealer ( 005cdddf1 )` |
| K7GW | `Password-Stealer ( 005cdddf1 )` |
| Kaspersky | `HEUR:Trojan-PSW.Win32.Convagent.gen` |
| Kingsoft | `Win64.Trojan-PSW.Coins.lba` |
| Lionic | `Trojan.Win32.Coins.i!c` |
| Malwarebytes | `Spyware.SalatStealer` |
| McAfeeD | `Trojan:Win/Stealer.LV` |
| MicroWorld-eScan | `Gen:Variant.Stealer.2177` |
| Microsoft 🛡️ | `Program:Win32/Wacapew.C!ml` |
| Paloalto | `generic.ml` |
| Panda | `Trj/PhxIK.A` |
| Rising | `Backdoor.PMax!8.2E40 (TFE:5:0PO2MmxgtPT)` |
| SentinelOne | `Static AI - Malicious PE` |
| Sophos | `Mal/Generic-S` |
| Symantec | `ML.Attribute.HighConfidence` |
| Tamiza | `Backdoor:Win64/PMax.L2A` |
| Tencent | `backdoor.win64.agentcjz.16008246` |
| Trapmine | `malicious.high.ml.score` |
| TrellixENS | `Artemis!A364463A84F8` |
| TrendMicro | `Trojan.Win32.CONVAGENT.USBLJV26` |
| TrendMicro-HouseCall | `Trojan.Win32.CONVAGENT.USBLJV26` |
| VIPRE | `Gen:Variant.Stealer.2177` |
| Varist | `W64/ABTrojan.QENF-7743` |
| ViRobot | `Trojan.Win.Z.Agent.2404352` |
| Zillya | `Trojan.GenKryptik.Win64.85966` |
| alibabacloud | `Trojan[stealer]:Win/Wacatac.B9nj` |
| huorong | `TrojanSpy/Stealer.gg` |

### [9052573ef6bc5a1d9b49…](https://bazaar.abuse.ch/sample/9052573ef6bc5a1d9b490ba350e6cc778e4b8e82507745437d68ce11fa237fba/) ⭐ **WOCHEN-SAMPLE**

- **Familie:** Tofsee
- **Erkannt von:** 23 von 73 Engines (31.5%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Trojan.Win32.Generic.4!c
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (23/73):**

| Engine | Erkannter Name |
|--------|----------------|
| APEX | `Malicious` |
| CrowdStrike | `win/malicious_confidence_60% (W)` |
| DeepInstinct | `MALICIOUS` |
| ESET-NOD32 | `Generik.NCOIXEB trojan` |
| Elastic | `malicious (high confidence)` |
| GData | `Win32.Trojan.Agent.USJKU2` |
| Google | `Detected` |
| Gridinsoft | `Trojan.Win32.Agent.cl` |
| Ikarus | `Trojan.SuspectCRC` |
| Kingsoft | `Win32.Troj.ravartar.v` |
| Lionic | `Trojan.Win32.Generic.4!c` |
| McAfeeD | `ti!9052573EF6BC` |
| Microsoft 🛡️ | `Trojan:Win32/Ravartar!rfn` |
| Panda | `Trj/PhxBzA.A` |
| Rising | `Trojan.Undefined!8.1327C (CLOUD)` |
| Sangfor | `Trojan.Win32.Agent.Vxr9` |
| Skyhigh | `BehavesLike.Win32.ObfuscatedPoly.wz` |
| Sophos | `Mal/Generic-S` |
| Symantec | `Trojan.Gen.MBT` |
| TrellixENS | `Artemis!DF37B018C2AC` |
| TrendMicro-HouseCall | `Trojan.Win32.Gen.TL0101LH26ZY` |
| Varist | `W32/ABTrojan.WEWW-7724` |
| alibabacloud | `Trojan:Win/Generik.NWXA!PC` |


## Top Tags

- **elf** (34×)
- **exe** (33×)
- **js** (15×)
- **upx-dec** (11×)
- **upx** (11×)
- **ps1** (8×)
- **infostealer** (6×)
- **honeypot** (6×)
- **cowrie** (4×)
- **signed** (4×)
- **SalatStealer** (3×)
- **backdoor** (3×)
- **remus** (3×)
- **RemusStealer** (3×)
- **Mirai** (3×)

## Änderungen – 24h-Vergleich

- ↑ **unbekannt** +16 (63→79)
- neu: **SalatStealer** (4)
- neu: **RemusStealer** (3)
- ↓ **Mirai** -8 (11→3)
- ↓ **VisionBot** -17 (19→2)
- neu: **Meterpreter** (1)
- neu: **SolarisLoader** (1)
- ↓ **Prometei** -2 (3→1)
- neu: **ValleyRAT** (1)
- neu: **Win64:MalwareX-gen [Pws]** (1)

## Änderungen – 7d-Vergleich

- ↑ **unbekannt** +29 (50→79)
- neu: **SalatStealer** (4)
- neu: **RemusStealer** (3)
- ↓ **Mirai** -26 (29→3)
- ↓ **VisionBot** -7 (9→2)
- neu: **Meterpreter** (1)
- neu: **SolarisLoader** (1)
- ↓ **Prometei** -4 (5→1)
- neu: **ValleyRAT** (1)
- neu: **Win64:MalwareX-gen [Pws]** (1)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 3.790 MB |
| σ Dateigröße | 10.458 MB |
| Ø Risiko-Score | 46.6/100 |
| Ø Klassifikations-Konfidenz | 45.6% |
| Samples mit VT | 5/101 |
| Samples mit MITRE | 5/101 |
| Eindeutige Familien | 15 |
| Eindeutige Tags | 43 |
| Unbekannte Familien | 4 (4.0%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 18:51 | [5f8e38eb5da2…](https://bazaar.abuse.ch/sample/5f8e38eb5da24356c8d15271877ec12ebf43583ea338828547fa27d8ea737230/) | `exe` | Meterpreter | 39.1 | – | – | 🇺🇸US |
| 18:50 | [5f867885475a…](https://bazaar.abuse.ch/sample/5f867885475a9ef2f837f86e2069eb1991fb5693fba25c46d22e76de2f8e4a72/) | `macho` | unbekannt | 32.7 | – | – | 🇺🇸US |
| 18:50 | [7ea150b8afc1…](https://bazaar.abuse.ch/sample/7ea150b8afc126abc6fc08abc44a6638e07a9a6016a968cb181c6c9db6324f81/) | `exe` | unbekannt | 39.1 | – | – | 🇺🇸US |
| 18:50 | [d3f130f63fd1…](https://bazaar.abuse.ch/sample/d3f130f63fd1a047de96c9acad193626b74196ef62dbc12e0aca05c15e46a723/) | `exe` | unbekannt | 39.1 | – | – | 🇺🇸US |
| 18:47 | [789d2093287a…](https://bazaar.abuse.ch/sample/789d2093287aec7854a0fb56980ba7a7890ffa289354c56784e698f42ec9ff6e/) | `zip` | unbekannt | 82.2 | – | – | 🇩🇪DE |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 17.12.2026 18:52 UTC*