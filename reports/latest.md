# MalwareBazaar – 08.12.2026 04:52 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `8c7f234429d2abf24af3…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **28** |
| Höchster Score | **88.2/100** – fec63801b3c319ad… |
| Häufigste Familie | **unbekannt** (48x) |
| Häufigster Typ | **elf** (42x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 5 Samples |
| MITRE gemappt | 19 Samples |
| Ø Dateigröße | 3.82 MB (σ=5.56) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 42 | 41.6%  ████████ |
| `exe` | 38 | 37.6%  ███████ |
| `apk` | 6 | 5.9%  █ |
| `sh` | 4 | 4.0%   |
| `dll` | 4 | 4.0%   |
| `macho` | 2 | 2.0%   |
| `msi` | 2 | 2.0%   |
| `lnk` | 1 | 1.0%   |
| `js` | 1 | 1.0%   |
| `hta` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 48 | 47.5% |
| 2 | Mirai | 12 | 11.9% |
| 3 | Snowlight | 10 | 9.9% |
| 4 | ConnectWise | 8 | 7.9% |
| 5 | DDoSAgent | 4 | 4.0% |
| 6 | Prometei | 3 | 3.0% |
| 7 | RemusStealer | 2 | 2.0% |
| 8 | njrat | 2 | 2.0% |
| 9 | ELF:MiraiDownloader-BA [Drp] | 1 | 1.0% |
| 10 | Agent | 1 | 1.0% |
| 11 | VShell | 1 | 1.0% |
| 12 | RemcosRAT | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Windows-Malware | 31 | 30.7% | 35% |
| Linux-Malware | 25 | 24.8% | 45% |
| Botnet/IoT | 17 | 16.8% | 89% |
| Infostealer | 8 | 7.9% | 75% |
| Android-Malware | 6 | 5.9% | 45% |
| RAT | 4 | 4.0% | 90% |
| Trojaner | 3 | 3.0% | 68% |
| Andere / Unbekannt | 3 | 3.0% | 20% |
| Worm | 2 | 2.0% | 75% |
| Skript/Dropper | 1 | 1.0% | 35% |
| Loader | 1 | 1.0% | 95% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 28 | 27.7% |
| 🟠 HOCH | 7 | 6.9% |
| 🟡 MITTEL | 63 | 62.4% |
| 🟢 NIEDRIG | 3 | 3.0% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [fec63801b3c319…](https://bazaar.abuse.ch/sample/fec63801b3c319ad3a32a495c1266f7803dce3de44b47a780bd1449324061178/) | RemcosRAT | RAT | **88.2** | 🔴 KRITISCH | – | – | ? |
| [4e33e692912102…](https://bazaar.abuse.ch/sample/4e33e69291210235d3633328ae0d1a84637e6934d564139a26b658e077996494/) | njrat | RAT | **86.8** | 🔴 KRITISCH | – | – | ? |
| [06be1a273662bc…](https://bazaar.abuse.ch/sample/06be1a273662bc63b73601ad69a4e78c2974dd5a726b4ce8866d90e63af18a09/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |
| [a140e0de48018f…](https://bazaar.abuse.ch/sample/a140e0de48018f323c087c66b06c2b6c1a6c995ac18aa34f9f09c82f32131d51/) | Mirai | Botnet/IoT | **83.5** | 🔴 KRITISCH | – | – | ? |
| [611bef2505bc97…](https://bazaar.abuse.ch/sample/611bef2505bc97956897193bfe810ef5a651fe21534b033284e4b33d7e113cbd/) | Mirai | Botnet/IoT | **83.4** | 🔴 KRITISCH | – | – | ? |
| [e7242d1e2b98e6…](https://bazaar.abuse.ch/sample/e7242d1e2b98e68027202eb569b3af094e433804343429d25ed242a47d617e9a/) | Mirai | Botnet/IoT | **83.0** | 🔴 KRITISCH | – | – | ? |
| [78a3a49e626fae…](https://bazaar.abuse.ch/sample/78a3a49e626faef95185c5d4f1b5c8d4df4bc20a36ff9ea898780c5abd0a165f/) | Mirai | Botnet/IoT | **82.9** | 🔴 KRITISCH | – | – | ? |
| [1a925a81ea9931…](https://bazaar.abuse.ch/sample/1a925a81ea993112bbd5730b89088c6cae90d6b2f80e0f6976ab6fe61245bb08/) | Mirai | Botnet/IoT | **82.9** | 🔴 KRITISCH | – | – | ? |
| [54e68d72f84d12…](https://bazaar.abuse.ch/sample/54e68d72f84d12a900a8edc092e037bcab628401e873bbd0f815cd71eb8acdae/) | Mirai | Botnet/IoT | **82.8** | 🔴 KRITISCH | – | – | ? |
| [f2512ee73cc797…](https://bazaar.abuse.ch/sample/f2512ee73cc797191e71e8ea8efc8ac5a8a1d864199b4183ac24b1bc98f176e0/) | Agent | Trojaner | **82.6** | 🔴 KRITISCH | 5.5% | ⚠️ KAUM ERKANNT | ✗ |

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

**Microsoft Defender (Pflicht-Check):** 81.1% Erkennungsrate (6714/8275 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.1% | 6714/8275 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.5% | 6411/8275 |
| 6 | Kaspersky | 75.3% | 6232/8274 |
| 7 | Ad-Aware | 75.0% | 3/4 |
| 8 | Google | 71.3% | 5894/8271 |
| 9 | Rising | 68.6% | 5678/8275 |
| 10 | Varist | 66.1% | 5468/8270 |
| 11 | Tencent | 65.3% | 5255/8049 |
| 12 | Avast | 64.9% | 5365/8271 |
| 13 | AVG | 64.9% | 5365/8270 |
| 14 | huorong | 61.2% | 5055/8266 |
| 15 | McAfeeD | 61.2% | 5059/8267 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 47 | 46.5% |
| 🪟 Windows | 45 | 44.6% |
| 🤖 Android | 6 | 5.9% |
| 🍎 macOS | 2 | 2.0% |
| ❓ Unbekannt | 1 | 1.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 89 | 88.1% |
| APK-Sideloading | 6 | 5.9% |
| USB / Wechselmedium | 2 | 2.0% |
| Trojanisierte Software | 2 | 2.0% |
| Drive-By / Exploit-Kit | 1 | 1.0% |
| MaaS-Loader | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇺🇸 US | 54 | 53.5% |
| 2 | 🇫🇷 FR | 14 | 13.9% |
| 3 | 🇩🇪 DE | 10 | 9.9% |
| 4 | 🇳🇱 NL | 8 | 7.9% |
| 5 | 🇨🇭 CH | 5 | 5.0% |
| 6 | 🌐 MY | 5 | 5.0% |
| 7 | 🌐 MN | 2 | 2.0% |
| 8 | 🇸🇬 SG | 1 | 1.0% |
| 9 | 🇯🇵 JP | 1 | 1.0% |
| 10 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 19 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 15 |
| Lateral Movement | 15 |
| Command and Control | 3 |
| Collection | 3 |
| Execution | 1 |
| Persistence | 1 |

<details><summary>fec63801b3c319ad3a32… – RemcosRAT | 🔴 KRITISCH 88.2/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>4e33e69291210235d363… – njrat | 🔴 KRITISCH 86.8/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>06be1a273662bc63b736… – Mirai | 🔴 KRITISCH 84.2/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>a140e0de48018f323c08… – Mirai | 🔴 KRITISCH 83.5/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>611bef2505bc97956897… – Mirai | 🔴 KRITISCH 83.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [2d10726df62143bcccaf…](https://bazaar.abuse.ch/sample/2d10726df62143bcccaf0e8aad31a49c36d876bdad541c00c90e3c6e1a625ec7/)

- **Familie:** ELF:MiraiDownloader-BA [Drp]
- **Erkannt von:** 21 von 73 Engines (28.8%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:MiraiDownloader-BA [Drp]
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (21/73):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:MiraiDownloader-BA [Drp]` |
| AhnLab-V3 | `Downloader/Linux.Mirai.XE119` |
| Antiy-AVL | `Trojan[Downloader]/Linux.Mirai` |
| Avast | `ELF:MiraiDownloader-BA [Drp]` |
| Avast-Mobile | `ELF:MiraiDownloader-QZ [Drp]` |
| Avira | `DR/LINUX.MiraiDown.BA` |
| Cynet | `Malicious (score: 99)` |
| F-Secure | `Dropper.DR/LINUX.MiraiDown.BA` |
| GData | `Linux.Trojan.Agent.FQ5XCH` |
| Jiangmin | `TrojanDownloader.Linux.alh` |
| Kaspersky | `HEUR:Trojan-Downloader.Linux.Mirai.d` |
| Lionic | `Trojan.Linux.Mirai.K!c` |
| McAfeeD | `ti!2D10726DF621` |
| Microsoft 🛡️ | `Trojan:Linux/Multiverze!rfn` |
| Rising | `Downloader.Mirai/Linux!8.13556 (TFE:14:kdlfdQPiYEI)` |
| Sangfor | `Suspicious.Linux.Save.a` |
| Sophos | `Mal/Generic-S` |
| Symantec | `Trojan.Gen.NPE` |
| Tencent | `Linux.Trojan-Downloader.Mirai.Uwhl` |
| alibabacloud | `DDoS:Linux/Mirai.A#` |
| huorong | `Trojan/Linux.Mirai.t` |

### [f2512ee73cc797191e71…](https://bazaar.abuse.ch/sample/f2512ee73cc797191e71e8ea8efc8ac5a8a1d864199b4183ac24b1bc98f176e0/)

- **Familie:** Agent
- **Erkannt von:** 4 von 73 Engines (5.5%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** Linux/DDoS.Agent.JR trojan
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (4/73):**

| Engine | Erkannter Name |
|--------|----------------|
| DrWeb | `Linux.BackDoor.Vision.161` |
| ESET-NOD32 | `Linux/DDoS.Agent.JR trojan` |
| Microsoft 🛡️ | `Trojan:Script/Wacatac.C!ml` |
| huorong | `Trojan/Linux.Mirai.kx` |

### [9a90ecff74226564e625…](https://bazaar.abuse.ch/sample/9a90ecff74226564e625745f41d1b177bfdb702a70f45183804409cb0946416a/)

- **Familie:** Malware
- **Erkannt von:** 15 von 73 Engines (20.5%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** W32.Malware.53CCC8
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (15/73):**

| Engine | Erkannter Name |
|--------|----------------|
| Antiy-AVL | `Trojan/Win32.Agent` |
| Bkav | `W32.Malware.53CCC8` |
| CrowdStrike | `win/malicious_confidence_70% (D)` |
| Cylance | `Unsafe` |
| DeepInstinct | `MALICIOUS` |
| Elastic | `malicious (high confidence)` |
| Google | `Detected` |
| Ikarus | `Trojan.Win32.Wacatac` |
| Microsoft 🛡️ | `Trojan:Win32/Wacatac.B!ml` |
| Paloalto | `generic.ml` |
| SentinelOne | `Static AI - Suspicious PE` |
| Sophos | `Generic ML PUA (PUA)` |
| Symantec | `ML.Attribute.HighConfidence` |
| Trapmine | `suspicious.low.ml.score` |
| Varist | `W64/ABApplication.TARX-8538` |

### [bd5a322befaa8090aed5…](https://bazaar.abuse.ch/sample/bd5a322befaa8090aed586f755099a913cf3014ae24ab2e3b5f20f5fa379d111/)

- **Familie:** Blackmoon
- **Erkannt von:** 42 von 73 Engines (57.5%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Gen:Variant.Yogi.89941
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Gen:Variant.Yogi.89941`

**Erkennende Engines (42/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Gen:Variant.Yogi.89941` |
| APEX | `Malicious` |
| Antiy-AVL | `Trojan[Packed]/Win32.VMProtect` |
| Arcabit | `Trojan.Yogi.D15F55` |
| Avira | `TR/Spy.Gen` |
| BitDefender 🛡️ | `Gen:Variant.Yogi.89941` |
| Bkav | `W32.Malware.4AEEF855` |
| CTX | `dll.unknown.yogi` |
| ClamAV | `Win.Dropper.Tiggre-9845940-0` |
| CrowdStrike | `win/malicious_confidence_100% (W)` |
| Cylance | `Unsafe` |
| Cynet | `Malicious (score: 100)` |
| DeepInstinct | `MALICIOUS` |
| ESET-NOD32 | `Win32/Packed.VMProtect.ACI trojan` |
| Elastic | `malicious (high confidence)` |
| Emsisoft | `Gen:Variant.Yogi.89941 (B)` |
| F-Secure | `Trojan.TR/Spy.Gen` |
| Fortinet | `W32/Blackmoon.D!tr` |
| GData | `Gen:Variant.Yogi.89941` |
| Google | `Detected` |
| Ikarus | `Trojan.Win32.Krypt` |
| K7AntiVirus | `Riskware ( 005cddec1 )` |
| K7GW | `Riskware ( 005cddec1 )` |
| Kaspersky | `HEUR:Trojan.Win32.Agent.gen` |
| Kingsoft | `malware.kb.a.1000` |
| Lionic | `Trojan.Win32.Generic.mu1G` |
| Malwarebytes | `Malware.AI.2070152639` |
| MaxSecure | `Trojan.W32.290224.Stealer.blackmoon.d.YR` |
| MicroWorld-eScan | `Gen:Variant.Yogi.89941` |
| Microsoft 🛡️ | `Trojan:Win32/Wacatac.C!ml` |
| NANO-Antivirus | `Virus.Win32.Gen.ccmw` |
| Sangfor | `Trojan.Win32.Save.BlackMoon` |
| SentinelOne | `Static AI - Suspicious PE` |
| Skyhigh | `BehavesLike.Win32.Infected.bh` |
| Sophos | `Generic ML PUA (PUA)` |
| Symantec | `ML.Attribute.HighConfidence` |
| Tencent | `Win32.Trojan.Agent.Qsmw` |
| TrellixENS | `Artemis!ACC29987E4E2` |
| VBA32 | `BScope.DDoS.Npf` |
| VIPRE | `Gen:Variant.Yogi.89941` |
| Varist | `W32/Floxif.A` |
| Yandex | `Trojan.VMProtect!Ge9QxgImtog` |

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

- **elf** (41×)
- **exe** (40×)
- **Mirai** (14×)
- **signed** (12×)
- **Snowlight** (10×)
- **ConnectWise** (8×)
- **rmm-abuse** (7×)
- **ScreenConnect** (7×)
- **upx-dec** (6×)
- **upx** (6×)
- **honeypot** (5×)
- **trojan.mirai** (4×)
- **Torii** (4×)
- **dll** (4×)
- **stealer** (3×)

## Änderungen – 24h-Vergleich

- ↓ **unbekannt** -10 (58→48)
- ↑ **Mirai** +9 (3→12)
- neu: **Snowlight** (10)
- neu: **ConnectWise** (8)
- ↓ **DDoSAgent** -12 (16→4)
- ↓ **Prometei** -7 (10→3)
- neu: **RemusStealer** (2)
- ↑ **njrat** +1 (1→2)
- neu: **ELF:MiraiDownloader-BA [Drp]** (1)
- weg: **Formbook** (war 3)
- weg: **XWorm** (war 2)

## Änderungen – 7d-Vergleich

- ↓ **unbekannt** -6 (54→48)
- ↓ **Mirai** -3 (15→12)
- ↑ **Snowlight** +7 (3→10)
- neu: **ConnectWise** (8)
- ↑ **DDoSAgent** +3 (1→4)
- ↓ **Prometei** -1 (4→3)
- neu: **RemusStealer** (2)
- neu: **ELF:MiraiDownloader-BA [Drp]** (1)
- neu: **Agent** (1)
- weg: **CoinMiner** (war 3)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 3.824 MB |
| σ Dateigröße | 5.559 MB |
| Ø Risiko-Score | 53.0/100 |
| Ø Klassifikations-Konfidenz | 54.5% |
| Samples mit VT | 5/101 |
| Samples mit MITRE | 19/101 |
| Eindeutige Familien | 20 |
| Eindeutige Tags | 53 |
| Unbekannte Familien | 3 (3.0%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 04:46 | [0b306f70a21a…](https://bazaar.abuse.ch/sample/0b306f70a21a646e8d5294628aa26409a03294257827c1f9c8dc8ff0917216dc/) | `exe` | unbekannt | 82.2 | – | – | 🇺🇸US |
| 04:33 | [ea2163fef063…](https://bazaar.abuse.ch/sample/ea2163fef063057eb6109a31e0524350cc67c29eab89d7286e7477775eae9d01/) | `macho` | unbekannt | 81.9 | – | – | 🇺🇸US |
| 04:31 | [06be1a273662…](https://bazaar.abuse.ch/sample/06be1a273662bc63b73601ad69a4e78c2974dd5a726b4ce8866d90e63af18a09/) | `elf` | Mirai | 84.2 | – | – | 🌐CH |
| 04:01 | [2d10726df621…](https://bazaar.abuse.ch/sample/2d10726df62143bcccaf0e8aad31a49c36d876bdad541c00c90e3c6e1a625ec7/) | `elf` | ELF:MiraiDownloader-BA | 80.3 | 28.8% | 🟡 SCHWACH ERKANNT | 🌐CH |
| 03:58 | [b1b4832d6b55…](https://bazaar.abuse.ch/sample/b1b4832d6b558dcf41a2c57fa9d9f9ebe3cd4a3a3f6398e8f89c46b140286f8e/) | `exe` | unbekannt | 76.7 | – | – | 🌐MN |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 08.12.2026 04:52 UTC*