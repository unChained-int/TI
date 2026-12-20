# MalwareBazaar – 20.12.2026 00:34 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `9052573ef6bc5a1d9b49…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **56** |
| Höchster Score | **87.6/100** – 08d404f0363aaf19… |
| Häufigste Familie | **Mirai** (52x) |
| Häufigster Typ | **elf** (54x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 4 Samples |
| MITRE gemappt | 53 Samples |
| Ø Dateigröße | 1.98 MB (σ=4.54) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 54 | 53.5%  ██████████ |
| `sh` | 22 | 21.8%  ████ |
| `exe` | 15 | 14.9%  ██ |
| `zip` | 3 | 3.0%   |
| `js` | 3 | 3.0%   |
| `msi` | 2 | 2.0%   |
| `dll` | 1 | 1.0%   |
| `apk` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | Mirai | 52 | 51.5% |
| 2 | unbekannt | 40 | 39.6% |
| 3 | Prometei | 2 | 2.0% |
| 4 | SalatStealer | 2 | 2.0% |
| 5 | Trojan.GenericKDZ.122750 | 1 | 1.0% |
| 6 | Trojan.GenericKD.82461163 | 1 | 1.0% |
| 7 | WARDENStealer | 1 | 1.0% |
| 8 | njrat | 1 | 1.0% |
| 9 | Tofsee | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Botnet/IoT | 52 | 51.5% | 95% |
| Andere / Unbekannt | 21 | 20.8% | 20% |
| Windows-Malware | 10 | 9.9% | 35% |
| Linux-Malware | 6 | 5.9% | 45% |
| Infostealer | 4 | 4.0% | 75% |
| Trojaner | 3 | 3.0% | 65% |
| Cryptominer | 1 | 1.0% | 75% |
| Loader | 1 | 1.0% | 75% |
| Android-Malware | 1 | 1.0% | 45% |
| Skript/Dropper | 1 | 1.0% | 35% |
| RAT | 1 | 1.0% | 95% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 56 | 55.4% |
| 🟠 HOCH | 6 | 5.9% |
| 🟡 MITTEL | 18 | 17.8% |
| 🟢 NIEDRIG | 21 | 20.8% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [08d404f0363aaf…](https://bazaar.abuse.ch/sample/08d404f0363aaf19a59fac7895f28d28bfa6972df00cded3cd6f3fa0d400dd1c/) | njrat | RAT | **87.6** | 🔴 KRITISCH | – | – | ? |
| [55ceca48f457d8…](https://bazaar.abuse.ch/sample/55ceca48f457d89cb00d0d01a5107822c34be5140f0dcefafa9702c0182930ba/) | Mirai | Botnet/IoT | **84.1** | 🔴 KRITISCH | – | – | ? |
| [68c982f285fb46…](https://bazaar.abuse.ch/sample/68c982f285fb463f698a72ae9f4b3493d51ae61e3ee9082445e81dc2878970af/) | Mirai | Botnet/IoT | **84.1** | 🔴 KRITISCH | – | – | ? |
| [b2485d01a8a501…](https://bazaar.abuse.ch/sample/b2485d01a8a501640c4e8ddcda24e78c122b13fe65c14656b9cbdb67ad0c2ded/) | Mirai | Botnet/IoT | **83.6** | 🔴 KRITISCH | – | – | ? |
| [d0188db6e58a99…](https://bazaar.abuse.ch/sample/d0188db6e58a99045430e9cc05aabf3d821f18bd3b19a0da1fc81e532513c47b/) | Mirai | Botnet/IoT | **82.2** | 🔴 KRITISCH | – | – | ? |
| [662c0f9fcbc761…](https://bazaar.abuse.ch/sample/662c0f9fcbc76166a704904f60a8f0a8d8aebe59cf2bd7e18c63951080511b8c/) | Mirai | Botnet/IoT | **82.2** | 🔴 KRITISCH | – | – | ? |
| [fe6987e513e8d2…](https://bazaar.abuse.ch/sample/fe6987e513e8d20d88f6e4a73b83c747c2ea68116a99e2c45d2b3f0cd6cacb37/) | Mirai | Botnet/IoT | **82.2** | 🔴 KRITISCH | – | – | ? |
| [7a2346aa4a250d…](https://bazaar.abuse.ch/sample/7a2346aa4a250d78e57aadbaedff34de9b71f23a767fd2de9cc862f42102b3e1/) | Mirai | Botnet/IoT | **82.2** | 🔴 KRITISCH | – | – | ? |
| [e4165b35a5fe73…](https://bazaar.abuse.ch/sample/e4165b35a5fe7363e9651e94cfd0cc4402e50b89521f360814f15f79868b2557/) | Mirai | Botnet/IoT | **82.2** | 🔴 KRITISCH | – | – | ? |
| [53be9f9d836561…](https://bazaar.abuse.ch/sample/53be9f9d83656193f924fe298dd7318d4d229b03174bb157496cec81b6573ef5/) | Mirai | Botnet/IoT | **82.2** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.0% Erkennungsrate (6796/8389 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.0% | 6796/8389 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.5% | 6498/8389 |
| 6 | Kaspersky | 75.1% | 6298/8388 |
| 7 | Ad-Aware | 75.0% | 3/4 |
| 8 | Google | 71.2% | 5974/8385 |
| 9 | Rising | 68.6% | 5758/8389 |
| 10 | Varist | 66.1% | 5540/8384 |
| 11 | Tencent | 65.2% | 5320/8163 |
| 12 | Avast | 64.7% | 5425/8385 |
| 13 | AVG | 64.7% | 5425/8384 |
| 14 | Tamiza | 63.5% | 61/96 |
| 15 | huorong | 61.1% | 5124/8380 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 79 | 78.2% |
| 🪟 Windows | 18 | 17.8% |
| ❓ Unbekannt | 2 | 2.0% |
| 📦 Archiv | 1 | 1.0% |
| 🤖 Android | 1 | 1.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 95 | 94.1% |
| Drive-By / Exploit-Kit | 3 | 3.0% |
| Trojanisierte Software | 2 | 2.0% |
| APK-Sideloading | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 72 | 71.3% |
| 2 | 🇺🇸 US | 14 | 13.9% |
| 3 | 🇫🇷 FR | 6 | 5.9% |
| 4 | 🇨🇭 CH | 3 | 3.0% |
| 5 | 🇳🇱 NL | 3 | 3.0% |
| 6 | 🇨🇿 CZ | 2 | 2.0% |
| 7 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 53 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 52 |
| Lateral Movement | 52 |
| Command and Control | 1 |
| Collection | 1 |

<details><summary>08d404f0363aaf19a59f… – njrat | 🔴 KRITISCH 87.6/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>55ceca48f457d89cb00d… – Mirai | 🔴 KRITISCH 84.1/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>68c982f285fb463f698a… – Mirai | 🔴 KRITISCH 84.1/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>b2485d01a8a501640c4e… – Mirai | 🔴 KRITISCH 83.6/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>d0188db6e58a99045430… – Mirai | 🔴 KRITISCH 82.2/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [e76650e9db5e36a1f272…](https://bazaar.abuse.ch/sample/e76650e9db5e36a1f27270fd0d08345ac5412d8e313369f053718fa4ffc25bfb/)

- **Familie:** Trojan.GenericKDZ.122750
- **Erkannt von:** 41 von 73 Engines (56.2%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Trojan.GenericKDZ.122750
- **VT-Reputation:** 0
- **Microsoft Defender:** ✓ **JA** – `Trojan.GenericKDZ.122750`

**Erkennende Engines (41/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Trojan.GenericKDZ.122750` |
| AVG | `Win64:MalwareX-gen [Hack]` |
| AhnLab-V3 | `Trojan/Win.Stealer.R813584` |
| Antiy-AVL | `Trojan[Miner]/JS.CoinMiner.xmr` |
| Arcabit | `Trojan.Generic.D1DF7E` |
| Avast | `Win64:MalwareX-gen [Hack]` |
| Avira | `EXP/W64.MalwareX` |
| BitDefender 🛡️ | `Trojan.GenericKDZ.122750` |
| CTX | `exe.trojan.generic` |
| CrowdStrike | `win/malicious_confidence_100% (D)` |
| Cylance | `Unsafe` |
| Cynet | `Malicious (score: 99)` |
| DeepInstinct | `MALICIOUS` |
| ESET-NOD32 | `Win64/PSW.Agent.ARX trojan` |
| Elastic | `malicious (high confidence)` |
| Emsisoft | `Trojan.GenericKDZ.122750 (B)` |
| F-Secure | `Exploit.EXP/W64.MalwareX` |
| Fortinet | `W64/Agent.ARX!tr` |
| GData | `Trojan.GenericKDZ.122750` |
| Google | `Detected` |
| Gridinsoft | `Trojan.Win64.Agent.oa!s1` |
| Ikarus | `Trojan.Win64.Agent` |
| K7AntiVirus | `Password-Stealer ( 006e793a1 )` |
| K7GW | `Password-Stealer ( 006e793a1 )` |
| Kaspersky | `HEUR:Trojan-PSW.Win32.Convagent.gen` |
| Malwarebytes | `Malware.AI.3435513524` |
| MaxSecure | `Trojan.W64.140826.LummaStealer.YR` |
| McAfeeD | `ti!E76650E9DB5E` |
| MicroWorld-eScan | `Trojan.GenericKDZ.122750` |
| Microsoft 🛡️ | `Trojan:Win32/Polazert!atmn` |
| Rising | `Spyware.Stealer!8.3090 (TFE:1:2oxevb8fhAV)` |
| SentinelOne | `Static AI - Malicious PE` |
| Symantec | `ML.Attribute.HighConfidence` |
| Tamiza | `Stealer:Win64/CryptBot.B` |
| Tencent | `Malware.Win32.Gencirc.11e8b9b6` |
| VBA32 | `TrojanPSW.Agent` |
| VIPRE | `Trojan.GenericKDZ.122750` |
| Varist | `W64/Agent.NWJ.gen!Eldorado` |
| VirIT | `Trojan.Win64.Gen_Heur.C` |
| Webroot | `Win.Trojan.Stealer` |
| huorong | `TrojanSpy/Stealer.gg` |

### [9c23d4525775d4c15497…](https://bazaar.abuse.ch/sample/9c23d4525775d4c15497bf941849ab6bb677cb073f050403731933f20653ee46/)

- **Familie:** Trojan.GenericKD.82461163
- **Erkannt von:** 41 von 73 Engines (56.2%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Trojan.GenericKD.82461163
- **VT-Reputation:** 0
- **Microsoft Defender:** ✓ **JA** – `Trojan.GenericKD.82461163`

**Erkennende Engines (41/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Trojan.GenericKD.82461163` |
| AVG | `Win64:MalwareX-gen [Hack]` |
| AhnLab-V3 | `Trojan/Win.Stealer.R813584` |
| Antiy-AVL | `Trojan[Miner]/JS.CoinMiner.xmr` |
| Arcabit | `Trojan.Generic.D4EA41EB` |
| Avast | `Win64:MalwareX-gen [Hack]` |
| Avira | `EXP/W64.MalwareX` |
| BitDefender 🛡️ | `Trojan.GenericKD.82461163` |
| CTX | `exe.trojan.generic` |
| CrowdStrike | `win/malicious_confidence_100% (D)` |
| Cylance | `Unsafe` |
| Cynet | `Malicious (score: 99)` |
| DeepInstinct | `MALICIOUS` |
| ESET-NOD32 | `Win64/PSW.Agent.ARX trojan` |
| Elastic | `malicious (high confidence)` |
| Emsisoft | `Trojan.GenericKD.82461163 (B)` |
| F-Secure | `Exploit.EXP/W64.MalwareX` |
| Fortinet | `W64/Agent.ARX!tr` |
| GData | `Trojan.GenericKD.82461163` |
| Google | `Detected` |
| Gridinsoft | `Trojan.Heur!.02212123` |
| Ikarus | `Trojan.Win64.Agent` |
| K7AntiVirus | `Password-Stealer ( 006e793a1 )` |
| K7GW | `Password-Stealer ( 006e793a1 )` |
| Kaspersky | `HEUR:Trojan-PSW.Win32.Convagent.gen` |
| Malwarebytes | `Spyware.Stealer` |
| MaxSecure | `Trojan.W64.140826.LummaStealer.YR` |
| McAfeeD | `ti!9C23D4525775` |
| MicroWorld-eScan | `Trojan.GenericKD.82461163` |
| Microsoft 🛡️ | `PWS:MSIL/Stealer!rfn` |
| Rising | `Spyware.Stealer!8.3090 (TFE:4:0rn8IDGbBxR)` |
| SentinelOne | `Static AI - Malicious PE` |
| Symantec | `ML.Attribute.HighConfidence` |
| Tamiza | `Stealer:Win64/CryptBot.B` |
| Tencent | `Malware.Win32.Gencirc.10c4ebbc` |
| VBA32 | `TrojanPSW.Convagent` |
| VIPRE | `Trojan.GenericKD.82461163` |
| Varist | `W64/Agent.NWJ.gen!Eldorado` |
| VirIT | `Trojan.Win64.Gen_Heur.C` |
| Webroot | `Win.Trojan.Stealer` |
| huorong | `TrojanSpy/Stealer.gg` |

### [1aed24b5a7c07b248350…](https://bazaar.abuse.ch/sample/1aed24b5a7c07b2483504bc67756cec252c5631be490a053b2881e7f587868ef/)

- **Familie:** SalatStealer
- **Erkannt von:** 36 von 73 Engines (49.3%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Trojan.Stealer.1833
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Trojan.Stealer.1833`

**Erkennende Engines (36/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Trojan.Stealer.1833` |
| AVG | `Win64:MalwareX-gen [Pws]` |
| AhnLab-V3 | `Trojan/Win.WallStealer.R803269` |
| Arcabit | `Trojan.Stealer.D729` |
| Avast | `Win64:MalwareX-gen [Pws]` |
| Avira | `TR/W64.MalwareX` |
| BitDefender 🛡️ | `Trojan.Stealer.1833` |
| CTX | `exe.trojan.generic` |
| ClamAV | `Win.Backdoor.LucidRook-10059729-0` |
| CrowdStrike | `win/malicious_confidence_60% (D)` |
| Cynet | `Malicious (score: 99)` |
| DeepInstinct | `MALICIOUS` |
| ESET-NOD32 | `Win64/Agent.CJZ trojan` |
| Elastic | `Windows.Exploit.Generic` |
| Emsisoft | `Trojan.Stealer.1833 (B)` |
| F-Secure | `Trojan.TR/W64.MalwareX` |
| Fortinet | `W64/MALD2.8071!tr` |
| GData | `Trojan.Stealer.1833` |
| Google | `Detected` |
| Ikarus | `Trojan-Spy.Win64.Agent` |
| Kaspersky | `VHO:Trojan-PSW.Win64.Coins.gen` |
| Malwarebytes | `Spyware.Stealer` |
| MaxSecure | `Trojan.W32.121225.SalatStealer.YR` |
| McAfeeD | `Trojan:Win/Windows.EAE` |
| MicroWorld-eScan | `Trojan.Stealer.1833` |
| Microsoft 🛡️ | `PWS:Win64/WallStealer.CI!MTB` |
| Rising | `Stealer.Salat!1.14D9E (CLASSIC)` |
| SentinelOne | `Static AI - Malicious PE` |
| Skyhigh | `BehavesLike.Win64.Dropper.vh` |
| Symantec | `ML.Attribute.HighConfidence` |
| Tamiza | `Stealer:Win64/CryptBot.F` |
| Tencent | `backdoor.win64.agentcjz.16008246` |
| Trapmine | `suspicious.low.ml.score` |
| VIPRE | `Trojan.Stealer.1833` |
| Varist | `W64/Agent.NUQ.gen!Eldorado` |
| huorong | `TrojanSpy/Stealer.gg` |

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

- **elf** (55×)
- **Mirai** (52×)
- **Torii** (45×)
- **sh** (22×)
- **exe** (16×)
- **ssh** (4×)
- **zip** (4×)
- **signed** (4×)
- **js** (3×)
- **Prometei** (2×)
- **msi** (2×)
- **honeypot** (2×)
- **upx-dec** (2×)
- **upx** (2×)
- **winpe-kit** (1×)

## Änderungen – 24h-Vergleich

- ↑ **Mirai** +40 (12→52)
- ↓ **unbekannt** -9 (49→40)
- ↓ **Prometei** -4 (6→2)
- neu: **SalatStealer** (2)
- neu: **Trojan.GenericKDZ.122750** (1)
- neu: **Trojan.GenericKD.82461163** (1)
- ↓ **WARDENStealer** -1 (2→1)
- weg: **VisionBot** (war 12)
- weg: **Snowlight** (war 5)
- weg: **CoinMiner** (war 2)
- weg: **ValleyRAT** (war 2)

## Änderungen – 7d-Vergleich

- ↑ **Mirai** +31 (21→52)
- ↓ **unbekannt** -13 (53→40)
- ↓ **Prometei** -3 (5→2)
- neu: **SalatStealer** (2)
- neu: **Trojan.GenericKDZ.122750** (1)
- neu: **Trojan.GenericKD.82461163** (1)
- weg: **VisionBot** (war 10)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 1.985 MB |
| σ Dateigröße | 4.539 MB |
| Ø Risiko-Score | 63.3/100 |
| Ø Klassifikations-Konfidenz | 67.3% |
| Samples mit VT | 4/101 |
| Samples mit MITRE | 53/101 |
| Eindeutige Familien | 9 |
| Eindeutige Tags | 36 |
| Unbekannte Familien | 21 (20.8%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 00:33 | [dbba66c41832…](https://bazaar.abuse.ch/sample/dbba66c418325de4898c5e19ebc11a9a9f3943f7024d9d6d5c7f1470bba0a78e/) | `zip` | unbekannt | 32.7 | – | – | 🌐CH |
| 00:33 | [4729b89096ee…](https://bazaar.abuse.ch/sample/4729b89096eee4f55a05ec9f2bab3ec40cea2b70d13a699abbd49e7d38cf70ef/) | `zip` | unbekannt | 32.7 | – | – | 🌐CH |
| 00:32 | [f628f1350557…](https://bazaar.abuse.ch/sample/f628f1350557d2b329e2d41ceae19c5671866f26fcf969ad4d4738ac5f11ef92/) | `exe` | unbekannt | 39.1 | – | – | 🇺🇸US |
| 00:32 | [adba8bf5065c…](https://bazaar.abuse.ch/sample/adba8bf5065c5bbe5ff52c8f650218b1a1307493787fc874a5c049f518548042/) | `exe` | unbekannt | 39.1 | – | – | 🇺🇸US |
| 00:31 | [7301556cf69a…](https://bazaar.abuse.ch/sample/7301556cf69a8b33183b2f6eb8586ece812695b47f17b901e22dedba9766e0bb/) | `zip` | unbekannt | 32.7 | – | – | 🌐CH |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 20.12.2026 00:34 UTC*