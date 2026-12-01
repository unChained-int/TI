# MalwareBazaar – 01.12.2026 18:51 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `8c7f234429d2abf24af3…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **100** |
| Kritisch (≥75) | **46** |
| Höchster Score | **95.0/100** – ad0fbde98e900b0a… |
| Häufigste Familie | **unbekannt** (39x) |
| Häufigster Typ | **elf** (63x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 5 Samples |
| MITRE gemappt | 38 Samples |
| Ø Dateigröße | 3.73 MB (σ=14.08) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 63 | 63.0%  ████████████ |
| `exe` | 13 | 13.0%  ██ |
| `zip` | 8 | 8.0%  █ |
| `xls` | 3 | 3.0%   |
| `js` | 2 | 2.0%   |
| `apk` | 2 | 2.0%   |
| `vbs` | 2 | 2.0%   |
| `sh` | 2 | 2.0%   |
| `bat` | 1 | 1.0%   |
| `py` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 39 | 39.0% |
| 2 | Mirai | 31 | 31.0% |
| 3 | Prometei | 8 | 8.0% |
| 4 | RemcosRAT | 6 | 6.0% |
| 5 | CoinMiner | 3 | 3.0% |
| 6 | Efimer | 2 | 2.0% |
| 7 | Gafgyt | 2 | 2.0% |
| 8 | Hajime | 1 | 1.0% |
| 9 | AgentTesla | 1 | 1.0% |
| 10 | PureRAT | 1 | 1.0% |
| 11 | PureLogsStealer | 1 | 1.0% |
| 12 | WARDENStealer | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Botnet/IoT | 33 | 33.0% | 95% |
| Linux-Malware | 29 | 29.0% | 45% |
| Andere / Unbekannt | 11 | 11.0% | 20% |
| RAT | 10 | 10.0% | 89% |
| Windows-Malware | 6 | 6.0% | 35% |
| Infostealer | 3 | 3.0% | 75% |
| Skript/Dropper | 2 | 2.0% | 35% |
| Cryptominer | 2 | 2.0% | 75% |
| Loader | 2 | 2.0% | 75% |
| Trojaner | 1 | 1.0% | 65% |
| Ransomware | 1 | 1.0% | 95% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 46 | 46.0% |
| 🟠 HOCH | 6 | 6.0% |
| 🟡 MITTEL | 37 | 37.0% |
| 🟢 NIEDRIG | 11 | 11.0% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [ad0fbde98e900b…](https://bazaar.abuse.ch/sample/ad0fbde98e900b0a147ad99483d471800a0f8afa5da02b6fb757e1ba963f94f8/) | WannaCry | Ransomware | **95.0** | 🔴 KRITISCH | – | – | ? |
| [7515de7b1080de…](https://bazaar.abuse.ch/sample/7515de7b1080de632def84f9c9d7c151360cc3eca1ca7036d00b5fc06aa3161c/) | RemcosRAT | RAT | **88.7** | 🔴 KRITISCH | – | – | ? |
| [4770e06ab868f9…](https://bazaar.abuse.ch/sample/4770e06ab868f9323a5d88d4c946039c74506620997b91195f3d916d0a872b05/) | RemcosRAT | RAT | **88.7** | 🔴 KRITISCH | – | – | ? |
| [1d0833d552f2f8…](https://bazaar.abuse.ch/sample/1d0833d552f2f8cfa2ac5b9622be53bc0e0ad49112fe4c2dbbf186a8e8389ac6/) | RemcosRAT | RAT | **87.7** | 🔴 KRITISCH | – | – | ? |
| [c4ededfa397a4c…](https://bazaar.abuse.ch/sample/c4ededfa397a4ca3cfb0c5e1eee8607c205114cca0ef4f4de7a8aad866886ff2/) | RemcosRAT | RAT | **87.7** | 🔴 KRITISCH | – | – | ? |
| [5c06ac30ea32c6…](https://bazaar.abuse.ch/sample/5c06ac30ea32c656a43161fd225b08fca90401e5d87511823d7952d0e0867488/) | RemcosRAT | RAT | **86.5** | 🔴 KRITISCH | – | – | ? |
| [b26e9ca66340c8…](https://bazaar.abuse.ch/sample/b26e9ca66340c8b2b3db9c0e4b675f219a75ab37cbfcfe3cf950d4c1674f8b6b/) | Mirai | Botnet/IoT | **84.5** | 🔴 KRITISCH | – | – | ? |
| [13df86e985787d…](https://bazaar.abuse.ch/sample/13df86e985787dc03d5d5d5648b2f531338c538013b84c9ea4c415d9b9a0020f/) | Mirai | Botnet/IoT | **84.3** | 🔴 KRITISCH | – | – | ? |
| [0eb268aeb7b3e6…](https://bazaar.abuse.ch/sample/0eb268aeb7b3e6ebfd7f4830a7e6871f918596ae3e22b1dfbe7090bdf9d8dd2d/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |
| [55d5011695998b…](https://bazaar.abuse.ch/sample/55d5011695998ba76d1b0bc2d161ccbbc3f3a04da856a62b71b439309d258ead/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.2% Erkennungsrate (6671/8213 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.0% | 23/25 |
| 2 | Microsoft 🛡️ | 81.2% | 6671/8213 |
| 3 | McAfee-GW-Edition | 80.0% | 4/5 |
| 4 | MAX | 80.0% | 8/10 |
| 5 | ESET-NOD32 | 77.5% | 6369/8213 |
| 6 | Kaspersky | 75.4% | 6192/8212 |
| 7 | Ad-Aware | 75.0% | 3/4 |
| 8 | Google | 71.3% | 5855/8209 |
| 9 | Rising | 68.7% | 5644/8213 |
| 10 | Varist | 66.2% | 5432/8208 |
| 11 | Tencent | 65.4% | 5221/7987 |
| 12 | Avast | 65.1% | 5342/8209 |
| 13 | AVG | 65.1% | 5342/8208 |
| 14 | McAfeeD | 61.3% | 5027/8205 |
| 15 | huorong | 61.1% | 5016/8205 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 65 | 65.0% |
| 🪟 Windows | 17 | 17.0% |
| 📦 Archiv | 9 | 9.0% |
| ❓ Unbekannt | 4 | 4.0% |
| 📄 Dokument | 3 | 3.0% |
| 🤖 Android | 2 | 2.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 90 | 90.0% |
| Phishing / E-Mail-Anhang | 3 | 3.0% |
| Drive-By / Exploit-Kit | 2 | 2.0% |
| APK-Sideloading | 2 | 2.0% |
| MaaS-Loader | 2 | 2.0% |
| Exploit / N-Day | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 62 | 62.0% |
| 2 | 🇺🇸 US | 9 | 9.0% |
| 3 | 🇸🇬 SG | 9 | 9.0% |
| 4 | 🇫🇷 FR | 9 | 9.0% |
| 5 | 🇪🇸 ES | 3 | 3.0% |
| 6 | 🇵🇱 PL | 2 | 2.0% |
| 7 | 🇭🇺 HU | 1 | 1.0% |
| 8 | 🇧🇷 BR | 1 | 1.0% |
| 9 | 🇳🇱 NL | 1 | 1.0% |
| 10 | 🇨🇭 CH | 1 | 1.0% |
| 11 | 🌐 EG | 1 | 1.0% |
| 12 | 🇸🇪 SE | 1 | 1.0% |

## MITRE ATT&CK

> 38 von 100 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 31 |
| Lateral Movement | 31 |
| Command and Control | 7 |
| Collection | 7 |

<details><summary>7515de7b1080de632def… – RemcosRAT | 🔴 KRITISCH 88.7/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>4770e06ab868f9323a5d… – RemcosRAT | 🔴 KRITISCH 88.7/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>1d0833d552f2f8cfa2ac… – RemcosRAT | 🔴 KRITISCH 87.7/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>c4ededfa397a4ca3cfb0… – RemcosRAT | 🔴 KRITISCH 87.7/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [6d60f9f0be91876523b6…](https://bazaar.abuse.ch/sample/6d60f9f0be91876523b6a70dbba3ed4ee13ce255f6c099ecac5d50018c280917/)

- **Familie:** Mirai
- **Erkannt von:** 24 von 73 Engines (32.9%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:Mirai-AWV [Trj]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (24/73):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:Mirai-AWV [Trj]` |
| Antiy-AVL | `Trojan[Backdoor]/Linux.Mirai.ba` |
| Avast | `ELF:Mirai-AWV [Trj]` |
| Avast-Mobile | `ELF:Mirai-AWV [Trj]` |
| Avira | `EXP/ELF.Mirai.Z.A` |
| ClamAV | `Unix.Trojan.Mirai-9441505-0` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.Mirai.11245` |
| ESET-NOD32 | `Linux/Mirai.CLG trojan` |
| Elastic | `Linux.Trojan.Gafgyt` |
| F-Secure | `Exploit.EXP/ELF.Mirai.Z.A` |
| Google | `Detected` |
| Ikarus | `Backdoor.Linux.Mirai` |
| Kaspersky | `HEUR:Backdoor.Linux.Mirai.cw` |
| MaxSecure | `Backdoor.WIN32.130121.Linux.Mirai.cw.YR` |
| McAfeeD | `Trojan:Linux/GenericY.BN` |
| Microsoft 🛡️ | `Trojan:Script/Wacatac.C!ml` |
| Rising | `Backdoor.Mirai/Linux!1.F3F6 (CLASSIC)` |
| SentinelOne | `Static AI - Malicious ELF` |
| Symantec | `Linux.Mirai` |
| Tencent | `Backdoor.Linux.Mirai.le` |
| Varist | `E32/Mirai.EH.gen!Camelot` |
| alibabacloud | `DDOS:Linux/Mirai` |
| huorong | `Trojan/Linux.Mirai.q` |

### [ec4edbe413beee91c615…](https://bazaar.abuse.ch/sample/ec4edbe413beee91c615dc486847eed97b7dacb38f9aced561bece5540ac0dac/)

- **Familie:** RemcosRAT
- **Erkannt von:** 24 von 72 Engines (33.3%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Exploit.CVE-2017-0199.04.Gen
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Exploit.CVE-2017-0199.04.Gen`

**Erkennende Engines (24/72):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Exploit.CVE-2017-0199.04.Gen` |
| AhnLab-V3 | `Downloader/XLS.Agent.XG127` |
| Arcabit | `Exploit.CVE-2017-0199.04.Gen` |
| BitDefender 🛡️ | `Exploit.CVE-2017-0199.04.Gen` |
| CTX | `xls.exploit-kit.cve-2017-0199` |
| ESET-NOD32 | `probably Win32/Exploit.CVE-2017-0199.C trojan` |
| Emsisoft | `Exploit.CVE-2017-0199.04.Gen (B)` |
| Fortinet | `MSExcel/CVE_2017_0199.DD!exploit` |
| GData | `Exploit.CVE-2017-0199.04.Gen` |
| Ikarus | `Exploit.CVE-2017-0199` |
| Kaspersky | `HEUR:Trojan.OLE2.UrcBadur.genw` |
| Lionic | `Trojan.MSExcel.UrcBadur.4!c` |
| McAfeeD | `Trojan:Office/Downloader.LK!1` |
| MicroWorld-eScan | `Exploit.CVE-2017-0199.04.Gen` |
| Rising | `Exploit.CVE-2017-0199!1.E43C (CLASSIC)` |
| SentinelOne | `Static AI - Suspicious OLE` |
| TACHYON | `Downloader/W97.CVE-2017-0199` |
| Tencent | `Win32.Trojan.Urcbadur.Dwnw` |
| TrendMicro | `HEUR_CVE170199.L` |
| TrendMicro-HouseCall | `HEUR_CVE170199.L` |
| VIPRE | `Exploit.CVE-2017-0199.04.Gen` |
| Varist | `CVE-2017-0199.A.gen!Camelot` |
| alibabacloud | `Exploit:Win/CVE-2017-0199.C` |
| huorong | `Exploit/CVE-2017-0199.t` |

### [9282a73be1f4d5037ce4…](https://bazaar.abuse.ch/sample/9282a73be1f4d5037ce4b16d6e01983ba05ae9819b0391de8d21e1c72b9f8917/)

- **Familie:** Prometei
- **Erkannt von:** 20 von 73 Engines (27.4%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Trojan.Linux.Prometei.12
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Trojan.Linux.Prometei.12`

**Erkennende Engines (20/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Trojan.Linux.Prometei.12` |
| Arcabit | `Trojan.Linux.Prometei.12` |
| BitDefender 🛡️ | `Trojan.Linux.Prometei.12` |
| CTX | `elf.trojan.prometei` |
| ClamAV | `Unix.Trojan.Prometei-10045451-0` |
| DrWeb | `Linux.BackDoor.Prometei.12` |
| ESET-NOD32 | `Linux/Prometei.B trojan` |
| Emsisoft | `Trojan.Linux.Prometei.12 (B)` |
| GData | `Trojan.Linux.Prometei.12` |
| Google | `Detected` |
| Ikarus | `Trojan.Linux.Prometei` |
| Kaspersky | `HEUR:Backdoor.Linux.Prometei.a` |
| MicroWorld-eScan | `Trojan.Linux.Prometei.12` |
| Microsoft 🛡️ | `Trojan:Linux/Coinminer.B` |
| Rising | `Backdoor.Prometei/Linux!1.DBE7 (CLASSIC)` |
| SentinelOne | `Static AI - Suspicious ELF` |
| Tencent | `Backdoor.Linux.Prometei.c` |
| VIPRE | `Trojan.Linux.Prometei.12` |
| Varist | `E64/Prometei.AD` |
| huorong | `Trojan/Prometei.c` |

### [9a6fb96d4d524f8ea2fe…](https://bazaar.abuse.ch/sample/9a6fb96d4d524f8ea2fe4c565fde72e726a220ddadac987c75aeef75c6ac599a/)

- **Familie:** WARDENStealer
- **Erkannt von:** 30 von 73 Engines (41.1%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** MalwareX-gen [Pws]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (30/73):**

| Engine | Erkannter Name |
|--------|----------------|
| APEX | `Malicious` |
| AVG | `MalwareX-gen [Pws]` |
| AhnLab-V3 | `Infostealer/Win.Lzveil.R801029` |
| Avast | `MalwareX-gen [Pws]` |
| Avira | `TR/W64.MalwareX` |
| Bkav | `W32.Malware.A5AE7B78` |
| CrowdStrike | `win/malicious_confidence_100% (D)` |
| Cylance | `Unsafe` |
| DeepInstinct | `MALICIOUS` |
| ESET-NOD32 | `Win64/Injector.AOW trojan` |
| Elastic | `malicious (high confidence)` |
| Fortinet | `W64/Injector.AOW!tr` |
| Google | `Detected` |
| Ikarus | `Trojan.Win64.Wacatac` |
| Kingsoft | `Win64.Troj.tedy.v` |
| Lionic | `Trojan.Win32.Generic.4!c` |
| Malwarebytes | `Trojan.Injector.RND.Generic` |
| MaxSecure | `Trojan.W32.251126.WardenStealer.a.swat.YR` |
| McAfeeD | `Trojan:Win/RavenStealer.NE` |
| Microsoft 🛡️ | `Trojan:Win64/Tedy.LH!MTB` |
| Rising | `Trojan.Kryptik@AI.97 (RDML:/PR9Yt0qVbbT7prw6DcjMg)` |
| Sangfor | `Trojan.Win64.Injector.Vi2j` |
| SentinelOne | `Static AI - Suspicious PE` |
| Sophos | `Mal/Generic-S` |
| Symantec | `ML.Attribute.HighConfidence` |
| Tencent | `Trojan.Win64.Shellcoderunner.16009525` |
| TrellixENS | `Artemis!EA45D1E1310E` |
| Varist | `W64/Agent.NJT.gen!Eldorado` |
| alibabacloud | `Trojan:Win/Tedy.LJ8PHU` |
| huorong | `Trojan/W64.Agent.dl!crit` |

### [8c7f234429d2abf24af3…](https://bazaar.abuse.ch/sample/8c7f234429d2abf24af3dc8f3eba810ac07596d04f93e040e6c4a7c031a76f69/) ⭐ **WOCHEN-SAMPLE**

- **Familie:** njrat
- **Erkannt von:** 51 von 73 Engines (69.9%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Gen:Heur.MSIL.Krypt.!cdmip!.2
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Gen:Heur.MSIL.Krypt.!cdmip!.2`

**Erkennende Engines (51/73):**

| Engine | Erkannter Name |
|--------|----------------|
| APEX | `Malicious` |
| AVG | `Win32:MalwareX-gen [Klg]` |
| AhnLab-V3 | `Malware/Gen.RL_Reputation.C4341029` |
| Antiy-AVL | `Trojan/MSIL.Bladabindi` |
| Arcabit | `Trojan.MSIL.Krypt.!cdmip!.2` |
| Avast | `Win32:MalwareX-gen [Klg]` |
| Avira | `TR/Dropper.Gen` |
| BitDefender 🛡️ | `Gen:Heur.MSIL.Krypt.!cdmip!.2` |
| Bkav | `W32.Malware.596430E` |
| CAT-QuickHeal | `Trojan.MsilFC.S26036257` |
| CTX | `exe.unknown.msil` |
| ClamAV | `Win.Packed.njRAT-7445143-0` |
| CrowdStrike | `win/malicious_confidence_100% (D)` |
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
| Ikarus | `Gen.MSIL.Krypt` |
| K7AntiVirus | `Trojan ( 700000201 )` |
| K7GW | `Trojan ( 700000201 )` |
| Kaspersky | `HEUR:Trojan-Spy.MSIL.KeyLogger.gen` |
| Kingsoft | `malware.kb.c.1000` |
| Malwarebytes | `Trojan.MalPack` |
| MaxSecure | `Trojan.W32.M161126.NjRat.YR` |
| McAfeeD | `ti!8C7F234429D2` |
| MicroWorld-eScan | `Gen:Heur.MSIL.Krypt.!cdmip!.2` |
| Microsoft 🛡️ | `Backdoor:MSIL/Bladabindi!atmn` |
| NANO-Antivirus | `Trojan.Win32.KeyLogger.lhiedu` |
| Panda | `Trj/GdSda.A` |
| Rising | `Backdoor.njRAT!1.9E49 (CLASSIC)` |
| SUPERAntiSpyware | `Trojan.Agent/Generic` |
| Sangfor | `Trojan.Win32.Save.a` |
| SentinelOne | `Static AI - Malicious PE` |
| Skyhigh | `GenericRXKJ-UU!0098AE1771B9` |
| Sophos | `ML/PE-A` |
| Symantec | `Backdoor.Ratenjay!gen3` |
| Tencent | `Trojan.Msil.Bladabindi.16009413` |
| Trapmine | `malicious.moderate.ml.score` |
| TrellixENS | `GenericRXKJ-UU!0098AE1771B9` |
| TrendMicro-HouseCall | `Trojan.Win32.VSX.PE04CAN` |
| VBA32 | `Trojan.MSIL.Bladabindi.Heur` |
| VIPRE | `Gen:Heur.MSIL.Krypt.!cdmip!.2` |
| Varist | `W32/Bladabindi.HK.gen!Eldorado` |
| VirIT | `Trojan.Win32.MSIL_Heur.A` |
| huorong | `Trojan/MSIL.Agent.q` |


## Top Tags

- **elf** (57×)
- **Mirai** (31×)
- **exe** (12×)
- **Prometei** (8×)
- **zip** (8×)
- **contains-pe** (7×)
- **Torii** (6×)
- **RemcosRAT** (6×)
- **detect-debug-environment** (3×)
- **CVE-2017-0199** (3×)
- **xls** (3×)
- **dll** (3×)
- **signed** (3×)
- **js** (2×)
- **RAT** (2×)

## Änderungen – 24h-Vergleich

- ↓ **unbekannt** -24 (63→39)
- ↑ **Mirai** +9 (22→31)
- ↓ **Prometei** -4 (12→8)
- neu: **RemcosRAT** (6)
- neu: **CoinMiner** (3)
- neu: **Efimer** (2)
- neu: **Gafgyt** (2)
- neu: **Hajime** (1)
- neu: **AgentTesla** (1)
- neu: **PureRAT** (1)

## Änderungen – 7d-Vergleich

- ↑ **Mirai** +14 (17→31)
- ↓ **Prometei** -1 (9→8)
- ↑ **RemcosRAT** +5 (1→6)
- ↑ **CoinMiner** +2 (1→3)
- neu: **Efimer** (2)
- neu: **Gafgyt** (2)
- neu: **Hajime** (1)
- neu: **PureRAT** (1)
- weg: **Snowlight** (war 3)
- weg: **ConnectWise** (war 2)
- weg: **FunStealer** (war 3)
- weg: **CatStorm** (war 2)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 3.734 MB |
| σ Dateigröße | 14.077 MB |
| Ø Risiko-Score | 60.7/100 |
| Ø Klassifikations-Konfidenz | 65.1% |
| Samples mit VT | 5/100 |
| Samples mit MITRE | 38/100 |
| Eindeutige Familien | 16 |
| Eindeutige Tags | 52 |
| Unbekannte Familien | 11 (11.0%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 18:50 | [564e3fa5e6f6…](https://bazaar.abuse.ch/sample/564e3fa5e6f6bd53c0dfc2a37e9734186406c9207f280daeb404b561192b33a5/) | `elf` | unbekannt | 43.4 | – | – | 🇩🇪DE |
| 18:45 | [b26e9ca66340…](https://bazaar.abuse.ch/sample/b26e9ca66340c8b2b3db9c0e4b675f219a75ab37cbfcfe3cf950d4c1674f8b6b/) | `elf` | Mirai | 84.5 | – | – | 🇩🇪DE |
| 18:44 | [74e9d26ae381…](https://bazaar.abuse.ch/sample/74e9d26ae3819d6a724615763dd88d44c7630ea8638c288957196af072775a18/) | `elf` | Prometei | 43.3 | – | – | 🇩🇪DE |
| 18:34 | [45db00cf3d8c…](https://bazaar.abuse.ch/sample/45db00cf3d8c43b0a5b3f2e323d0c711d3579a417b7003d29bd4c782f38a0cc2/) | `elf` | unbekannt | 43.1 | – | – | 🇩🇪DE |
| 18:32 | [13df86e98578…](https://bazaar.abuse.ch/sample/13df86e985787dc03d5d5d5648b2f531338c538013b84c9ea4c415d9b9a0020f/) | `elf` | Mirai | 84.3 | – | – | 🇩🇪DE |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 01.12.2026 18:51 UTC*