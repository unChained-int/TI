# MalwareBazaar – 19.12.2026 16:42 UTC

Dieser Run hat **90 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `9052573ef6bc5a1d9b49…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **91** |
| Kritisch (≥75) | **24** |
| Höchster Score | **89.6/100** – 22c4156eac869434… |
| Häufigste Familie | **unbekannt** (51x) |
| Häufigster Typ | **elf** (26x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 5 Samples |
| MITRE gemappt | 8 Samples |
| Ø Dateigröße | 5.78 MB (σ=16.97) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 26 | 28.6%  █████ |
| `exe` | 23 | 25.3%  █████ |
| `js` | 9 | 9.9%  █ |
| `sh` | 9 | 9.9%  █ |
| `zip` | 8 | 8.8%  █ |
| `ps1` | 8 | 8.8%  █ |
| `apk` | 4 | 4.4%   |
| `py` | 1 | 1.1%   |
| `msi` | 1 | 1.1%   |
| `7z` | 1 | 1.1%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 51 | 56.0% |
| 2 | Prometei | 8 | 8.8% |
| 3 | WARDENStealer | 6 | 6.6% |
| 4 | VisionBot | 5 | 5.5% |
| 5 | CoinMiner | 4 | 4.4% |
| 6 | ValleyRAT | 4 | 4.4% |
| 7 | Mirai | 3 | 3.3% |
| 8 | njrat | 2 | 2.2% |
| 9 | Vidar | 2 | 2.2% |
| 10 | DCRat | 1 | 1.1% |
| 11 | ConnectWise | 1 | 1.1% |
| 12 | Agent | 1 | 1.1% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Linux-Malware | 20 | 22.0% | 45% |
| Andere / Unbekannt | 18 | 19.8% | 20% |
| Skript/Dropper | 12 | 13.2% | 35% |
| Infostealer | 12 | 13.2% | 78% |
| RAT | 8 | 8.8% | 82% |
| Windows-Malware | 6 | 6.6% | 35% |
| Cryptominer | 4 | 4.4% | 75% |
| Android-Malware | 3 | 3.3% | 45% |
| Botnet/IoT | 3 | 3.3% | 95% |
| Loader | 3 | 3.3% | 75% |
| Trojaner | 2 | 2.2% | 65% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 24 | 26.4% |
| 🟠 HOCH | 8 | 8.8% |
| 🟡 MITTEL | 41 | 45.1% |
| 🟢 NIEDRIG | 18 | 19.8% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [22c4156eac8694…](https://bazaar.abuse.ch/sample/22c4156eac8694346fde7a034d4823e2aa21204d7020a9801a41a3210f2b545d/) | njrat | RAT | **89.6** | 🔴 KRITISCH | – | – | ? |
| [9592649cf08cec…](https://bazaar.abuse.ch/sample/9592649cf08cec665a3515e1f7c988f22751cce90222310d2dd8f09399dd3af9/) | DCRat | RAT | **89.5** | 🔴 KRITISCH | – | – | ? |
| [e8ea1f088f3905…](https://bazaar.abuse.ch/sample/e8ea1f088f39052cd5659e64e42ea3f2bcfee92133deeb79ba2ddc092ced2a92/) | Vidar | Infostealer | **88.4** | 🔴 KRITISCH | – | – | ? |
| [ae3d123f708cd5…](https://bazaar.abuse.ch/sample/ae3d123f708cd522a71605e6038d02a7f0d1f7e26beb2807a0ec50ff1ffecd11/) | Vidar | Infostealer | **86.9** | 🔴 KRITISCH | – | – | ? |
| [81de2fc7b76251…](https://bazaar.abuse.ch/sample/81de2fc7b762517379852692ea1e141d128118fa6d4beb96f6322c8dabc31467/) | Mirai | Botnet/IoT | **83.0** | 🔴 KRITISCH | – | – | ? |
| [94d7fb3bbee159…](https://bazaar.abuse.ch/sample/94d7fb3bbee15923ace833c628a7b5967acbc0af9480414b27ca51e0e5728d9c/) | Mirai | Botnet/IoT | **82.3** | 🔴 KRITISCH | – | – | ? |
| [c0fc72c95a9136…](https://bazaar.abuse.ch/sample/c0fc72c95a9136c0734823644dcfbc6b142cd85de55ddd6d0dd553d335b99127/) | Mirai | Botnet/IoT | **82.1** | 🔴 KRITISCH | – | – | ? |
| [5189f834dbd514…](https://bazaar.abuse.ch/sample/5189f834dbd5143a8cc974e7e6d7a04189155411cf12b9911f738a94f8a9c02b/) | Agent | Trojaner | **81.7** | 🔴 KRITISCH | 2.7% | ⚠️ KAUM ERKANNT | ✗ |
| [6f623425980d0d…](https://bazaar.abuse.ch/sample/6f623425980d0d249cc61972bbb92d729954217818f01540ac08511072be9e90/) | njrat | RAT | **80.0** | 🔴 KRITISCH | 47.9% | 🟠 MÄSSIG ERKANNT | ✓ |
| [7cce397c5bb384…](https://bazaar.abuse.ch/sample/7cce397c5bb384b44512642452387f0d9afc4cad5e4f335cf375980207856ff6/) | unbekannt | Infostealer | **79.4** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.0% Erkennungsrate (6788/8380 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.0% | 6788/8380 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.5% | 6491/8380 |
| 6 | Kaspersky | 75.1% | 6292/8379 |
| 7 | Ad-Aware | 75.0% | 3/4 |
| 8 | Google | 71.3% | 5968/8376 |
| 9 | Rising | 68.6% | 5750/8380 |
| 10 | Varist | 66.1% | 5534/8375 |
| 11 | Tencent | 65.2% | 5315/8154 |
| 12 | Avast | 64.7% | 5420/8376 |
| 13 | AVG | 64.7% | 5420/8375 |
| 14 | Tamiza | 63.2% | 55/87 |
| 15 | huorong | 61.1% | 5118/8371 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 40 | 44.0% |
| 🪟 Windows | 33 | 36.3% |
| ❓ Unbekannt | 10 | 11.0% |
| 🤖 Android | 4 | 4.4% |
| 📦 Archiv | 4 | 4.4% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 71 | 78.0% |
| Drive-By / Exploit-Kit | 9 | 9.9% |
| MaaS-Loader | 5 | 5.5% |
| APK-Sideloading | 4 | 4.4% |
| Trojanisierte Software | 2 | 2.2% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 27 | 29.7% |
| 2 | 🇺🇸 US | 17 | 18.7% |
| 3 | 🇹🇷 TR | 15 | 16.5% |
| 4 | 🇫🇷 FR | 12 | 13.2% |
| 5 | 🇨🇭 CH | 7 | 7.7% |
| 6 | 🇯🇵 JP | 5 | 5.5% |
| 7 | 🇳🇱 NL | 3 | 3.3% |
| 8 | 🇨🇦 CA | 3 | 3.3% |
| 9 | 🇭🇺 HU | 1 | 1.1% |
| 10 | 🌐 Unbekannt | 1 | 1.1% |

## MITRE ATT&CK

> 8 von 91 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Collection | 4 |
| Initial Access | 3 |
| Lateral Movement | 3 |
| Command and Control | 2 |
| Credential Access | 2 |
| Exfiltration | 2 |
| Impact | 1 |

<details><summary>22c4156eac8694346fde… – njrat | 🔴 KRITISCH 89.6/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>e8ea1f088f39052cd565… – Vidar | 🔴 KRITISCH 88.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Credential Access | [T1555](https://attack.mitre.org/techniques/T1555/) | Credentials from Password Stores |
| Collection | [T1005](https://attack.mitre.org/techniques/T1005/) | Data from Local System |
| Exfiltration | [T1041](https://attack.mitre.org/techniques/T1041/) | Exfiltration Over C2 Channel |

</details>
<details><summary>ae3d123f708cd522a716… – Vidar | 🔴 KRITISCH 86.9/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Credential Access | [T1555](https://attack.mitre.org/techniques/T1555/) | Credentials from Password Stores |
| Collection | [T1005](https://attack.mitre.org/techniques/T1005/) | Data from Local System |
| Exfiltration | [T1041](https://attack.mitre.org/techniques/T1041/) | Exfiltration Over C2 Channel |

</details>
<details><summary>81de2fc7b76251737985… – Mirai | 🔴 KRITISCH 83.0/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [6f623425980d0d249cc6…](https://bazaar.abuse.ch/sample/6f623425980d0d249cc61972bbb92d729954217818f01540ac08511072be9e90/)

- **Familie:** njrat
- **Erkannt von:** 35 von 73 Engines (47.9%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Gen:Heur.MSIL.Krypt.!cdmip!.2
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Backdoor:MSIL/Bladabindi!atmn`

**Erkennende Engines (35/73):**

| Engine | Erkannter Name |
|--------|----------------|
| APEX | `Malicious` |
| Antiy-AVL | `Trojan/MSIL.Bladabindi` |
| Arcabit | `Trojan.MSIL.Krypt.!cdmip!.2` |
| Avira | `TR/Dropper.Gen` |
| CAT-QuickHeal | `Trojan.MsilFC.S26036257` |
| ClamAV | `Win.Packed.njRAT-7445143-0` |
| CrowdStrike | `win/malicious_confidence_100% (W)` |
| Cylance | `Unsafe` |
| ESET-NOD32 | `MSIL/Bladabindi.AZ trojan` |
| Elastic | `malicious (high confidence)` |
| F-Secure | `Trojan.TR/Dropper.Gen` |
| Fortinet | `MSIL/MALD2.F963!tr` |
| GData | `Gen:Heur.MSIL.Krypt.!cdmip!.2` |
| Google | `Detected` |
| Ikarus | `Gen.MSIL.Krypt` |
| K7AntiVirus | `Trojan ( 700000201 )` |
| Kingsoft | `malware.kb.c.1000` |
| Malwarebytes | `Trojan.MalPack` |
| MaxSecure | `Trojan.W32.251126.NjRAT.c.swat.YR` |
| McAfeeD | `Trojan:Win/Bladabindi.EBA` |
| MicroWorld-eScan | `Gen:Heur.MSIL.Krypt.!cdmip!.2` |
| Microsoft 🛡️ | `Backdoor:MSIL/Bladabindi!atmn` |
| NANO-Antivirus | `Trojan.Win32.KeyLogger.lhiedu` |
| Sangfor | `Trojan.Win32.Save.a` |
| SentinelOne | `Static AI - Malicious PE` |
| Sophos | `ML/PE-A` |
| Symantec | `Backdoor.Ratenjay!gen3` |
| Tamiza | `Backdoor:MSIL/NjRAT.A` |
| Tencent | `Trojan.Msil.Bladabindi.16009413` |
| Trapmine | `malicious.moderate.ml.score` |
| TrendMicro-HouseCall | `Trojan.Win32.VSX.PE04CAV` |
| VBA32 | `Trojan.MSIL.Bladabindi.Heur` |
| VIPRE | `Gen:Heur.MSIL.Krypt.!cdmip!.2` |
| VirIT | `Trojan.Win32.MSIL_Heur.A` |
| huorong | `Trojan/MSIL.Agent.q` |

### [5189f834dbd5143a8cc9…](https://bazaar.abuse.ch/sample/5189f834dbd5143a8cc974e7e6d7a04189155411cf12b9911f738a94f8a9c02b/)

- **Familie:** Agent
- **Erkannt von:** 2 von 73 Engines (2.7%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** HEUR:TrojanDownloader/Linux.Agent.am
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (2/73):**

| Engine | Erkannter Name |
|--------|----------------|
| Tamiza | `Trojan:SH/IotBotnetDropper.T3` |
| huorong | `HEUR:TrojanDownloader/Linux.Agent.am` |

### [9ac605690f954f54ac69…](https://bazaar.abuse.ch/sample/9ac605690f954f54ac691b9ffd6196043c027325f97f4cbc968071a3dabbe6d8/)

- **Familie:** Yogi
- **Erkannt von:** 30 von 73 Engines (41.1%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Gen:Variant.Yogi.165134
- **VT-Reputation:** 0
- **Microsoft Defender:** ✓ **JA** – `Gen:Variant.Yogi.165134`

**Erkennende Engines (30/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Gen:Variant.Yogi.165134` |
| APEX | `Malicious` |
| AVG | `MalwareX-gen [Misc]` |
| Arcabit | `Trojan.Yogi.D2850E` |
| Avast | `MalwareX-gen [Misc]` |
| BitDefender 🛡️ | `Gen:Variant.Yogi.165134` |
| CTX | `exe.unknown.yogi` |
| CrowdStrike | `win/malicious_confidence_100% (W)` |
| Cylance | `Unsafe` |
| DeepInstinct | `MALICIOUS` |
| ESET-NOD32 | `MSIL/Agent.HFK trojan` |
| Elastic | `malicious (high confidence)` |
| Emsisoft | `Gen:Variant.Yogi.165134 (B)` |
| GData | `Gen:Variant.Yogi.165134` |
| Google | `Detected` |
| Ikarus | `Trojan.MSIL.Agent` |
| Kaspersky | `UDS:Trojan.MSIL.Staser.gen` |
| Malwarebytes | `Malware.AI.4168614079` |
| McAfeeD | `ti!9AC605690F95` |
| MicroWorld-eScan | `Gen:Variant.Yogi.165134` |
| Microsoft 🛡️ | `Trojan:Win32/Wacatac.B!ml` |
| Rising | `Trojan.Agent!8.B1E (CLOUD)` |
| Sangfor | `Trojan.Win32.Agent.Vy5r` |
| SentinelOne | `Static AI - Suspicious PE` |
| Sophos | `Mal/Generic-S` |
| Tamiza | `Banker:MSIL/ClipBanker.C` |
| TrellixENS | `Artemis!8753FABA46FC` |
| VIPRE | `Gen:Variant.Yogi.165134` |
| VirIT | `Trojan.Win64.MSIL_Heur.A` |
| alibabacloud | `Trojan:MSIL/Yogi.Gen` |

### [3dfc164f3139cb3ac2eb…](https://bazaar.abuse.ch/sample/3dfc164f3139cb3ac2ebd34ce8bbf53f7e9ab884c6f06fba3a0a2af8af6ba5e8/)

- **Familie:** WARDENStealer
- **Erkannt von:** 22 von 73 Engines (30.1%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Win64:Evo-gen [Trj]
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (22/73):**

| Engine | Erkannter Name |
|--------|----------------|
| APEX | `Malicious` |
| AVG | `Win64:Evo-gen [Trj]` |
| AhnLab-V3 | `Trojan/Win.Generic.R801195` |
| Avast | `Win64:Evo-gen [Trj]` |
| Avira | `TR/W64.Evo` |
| Cynet | `Malicious (score: 100)` |
| ESET-NOD32 | `Win64/Kryptik_AGen.AUA trojan` |
| Elastic | `malicious (high confidence)` |
| F-Secure | `Trojan.TR/W64.Evo` |
| Google | `Detected` |
| Ikarus | `Trojan.Win64.Kryptik_agen` |
| Kaspersky | `UDS:Trojan-PSW.Win64.Warden` |
| Malwarebytes | `Trojan.Crypt` |
| MaxSecure | `Trojan.W32.081226.Wacap.a.swat.YR` |
| McAfeeD | `Trojan:Win/Wacapew.GFV` |
| Microsoft 🛡️ | `Trojan:Win32/Wacatac.B!ml` |
| Rising | `Trojan.Kryptik@AI.97 (RDML:B0mCyKxonv+8yb+eTJ4iDA)` |
| Sophos | `Mal/Generic-S` |
| Tamiza | `Trojan:Win64/WipedRelocCrypter.T3` |
| Tencent | `Trojan.Win64.Shellcoderunner.16009525` |
| Trapmine | `malicious.high.ml.score` |
| Varist | `W64/Kryptik.ODO.gen!Eldorado` |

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

- **elf** (29×)
- **exe** (22×)
- **ClickFix** (10×)
- **js** (9×)
- **Prometei** (9×)
- **ps1** (8×)
- **DPRK** (8×)
- **PolinRider** (8×)
- **vscode** (8×)
- **telnet** (6×)
- **zip** (5×)
- **VisionBot** (5×)
- **honeypot** (5×)
- **loader** (5×)
- **SilverFox** (5×)

## Änderungen – 24h-Vergleich

- ↑ **unbekannt** +3 (48→51)
- ↑ **Prometei** +5 (3→8)
- ↑ **WARDENStealer** +5 (1→6)
- ↓ **VisionBot** -3 (8→5)
- ↑ **CoinMiner** +3 (1→4)
- ↑ **ValleyRAT** +3 (1→4)
- ↓ **Mirai** -20 (23→3)
- neu: **Vidar** (2)
- neu: **DCRat** (1)
- weg: **Snowlight** (war 5)

## Änderungen – 7d-Vergleich

- ↓ **unbekannt** -2 (53→51)
- ↑ **Prometei** +3 (5→8)
- neu: **WARDENStealer** (6)
- ↓ **VisionBot** -5 (10→5)
- ↑ **CoinMiner** +3 (1→4)
- neu: **ValleyRAT** (4)
- ↓ **Mirai** -19 (22→3)
- ↑ **njrat** +1 (1→2)
- neu: **Vidar** (2)
- neu: **DCRat** (1)
- weg: **Snowlight** (war 2)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 5.778 MB |
| σ Dateigröße | 16.966 MB |
| Ø Risiko-Score | 50.9/100 |
| Ø Klassifikations-Konfidenz | 50.2% |
| Samples mit VT | 5/91 |
| Samples mit MITRE | 8/91 |
| Eindeutige Familien | 15 |
| Eindeutige Tags | 62 |
| Unbekannte Familien | 18 (19.8%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 16:30 | [6bf46e408477…](https://bazaar.abuse.ch/sample/6bf46e4084778d370cd2963bd2b99fd5d61144f79cddc7d99826c71727700df5/) | `zip` | unbekannt | 32.6 | – | – | 🌐CH |
| 16:30 | [22c4156eac86…](https://bazaar.abuse.ch/sample/22c4156eac8694346fde7a034d4823e2aa21204d7020a9801a41a3210f2b545d/) | `exe` | njrat | 89.6 | – | – | 🇳🇱NL |
| 16:26 | [9592649cf08c…](https://bazaar.abuse.ch/sample/9592649cf08cec665a3515e1f7c988f22751cce90222310d2dd8f09399dd3af9/) | `exe` | DCRat | 89.5 | – | – | 🇺🇸US |
| 16:19 | [447f60954225…](https://bazaar.abuse.ch/sample/447f609542256ebcef7da888bb59ed24f8a167eac0c88293306bee743b629967/) | `js` | unbekannt | 38.8 | – | – | 🌐HU |
| 16:05 | [6f623425980d…](https://bazaar.abuse.ch/sample/6f623425980d0d249cc61972bbb92d729954217818f01540ac08511072be9e90/) | `exe` | njrat | 80.0 | 47.9% | 🟠 MÄSSIG ERKANNT | 🇳🇱NL |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 19.12.2026 16:42 UTC*