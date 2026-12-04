# MalwareBazaar – 04.12.2026 18:49 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `8c7f234429d2abf24af3…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **29** |
| Höchster Score | **84.5/100** – fbd66ea44e332203… |
| Häufigste Familie | **unbekannt** (48x) |
| Häufigster Typ | **elf** (34x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 5 Samples |
| MITRE gemappt | 27 Samples |
| Ø Dateigröße | 2.69 MB (σ=13.14) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 34 | 33.7%  ██████ |
| `macho` | 30 | 29.7%  █████ |
| `exe` | 28 | 27.7%  █████ |
| `sh` | 3 | 3.0%   |
| `vbs` | 1 | 1.0%   |
| `dll` | 1 | 1.0%   |
| `apk` | 1 | 1.0%   |
| `msi` | 1 | 1.0%   |
| `zip` | 1 | 1.0%   |
| `js` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 48 | 47.5% |
| 2 | Mirai | 26 | 25.7% |
| 3 | VShell | 19 | 18.8% |
| 4 | Prometei | 4 | 4.0% |
| 5 | Rozena | 1 | 1.0% |
| 6 | Trojan.GenericKD.82435670 | 1 | 1.0% |
| 7 | Shell | 1 | 1.0% |
| 8 | njrat | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Andere / Unbekannt | 33 | 32.7% | 20% |
| Botnet/IoT | 26 | 25.7% | 95% |
| Windows-Malware | 24 | 23.8% | 35% |
| Linux-Malware | 8 | 7.9% | 45% |
| Trojaner | 4 | 4.0% | 65% |
| Skript/Dropper | 2 | 2.0% | 35% |
| Loader | 1 | 1.0% | 75% |
| Android-Malware | 1 | 1.0% | 45% |
| Infostealer | 1 | 1.0% | 75% |
| RAT | 1 | 1.0% | 95% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 29 | 28.7% |
| 🟠 HOCH | 4 | 4.0% |
| 🟡 MITTEL | 35 | 34.7% |
| 🟢 NIEDRIG | 33 | 32.7% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [fbd66ea44e3322…](https://bazaar.abuse.ch/sample/fbd66ea44e33220307de74ad7bdf4bbb6a99f00d8d569f0d5994caf9ee5da344/) | Mirai | Botnet/IoT | **84.5** | 🔴 KRITISCH | – | – | ? |
| [010e25a980f573…](https://bazaar.abuse.ch/sample/010e25a980f5736edeb94bf200e70eb9c62c5e297fd88ba226b57aeaa52e1027/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [3da8ba5b0b45b2…](https://bazaar.abuse.ch/sample/3da8ba5b0b45b254dd2f9d596eacc1aba4c44a784f9d879bf21880e59bfa32d4/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [a2905ad22a665b…](https://bazaar.abuse.ch/sample/a2905ad22a665bf052c2f4addf97e5bca2f1c7ef3b22d4ede960b8821cf3c037/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [d61031228439d8…](https://bazaar.abuse.ch/sample/d61031228439d86a87209261cd564ccb06169ffaf2949241f868036e82e6dfd8/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [1e5823ef7bf427…](https://bazaar.abuse.ch/sample/1e5823ef7bf427679249009542b39b0e05ca6dd6a549d98c868c5dce3b6de17d/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [8c66e661226437…](https://bazaar.abuse.ch/sample/8c66e66122643725898a2b8771e8addaeda8e37f8bd81ede0ca1b124e3cdff60/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [810986be0e2fa7…](https://bazaar.abuse.ch/sample/810986be0e2fa7329499392c2ea47a03fbcc4f5f6de8a7b278519de6c0a92bb8/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [885e89bf439fb9…](https://bazaar.abuse.ch/sample/885e89bf439fb915457eb7ed55998d8f251af777bed531ed860c786b67355bc8/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [49c56e7739772f…](https://bazaar.abuse.ch/sample/49c56e7739772fd14685957b030ca5d28b7eb4ad441e73ab467265696dd3d65f/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.2% Erkennungsrate (6683/8233 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.0% | 23/25 |
| 2 | Microsoft 🛡️ | 81.2% | 6683/8233 |
| 3 | McAfee-GW-Edition | 80.0% | 4/5 |
| 4 | MAX | 80.0% | 8/10 |
| 5 | ESET-NOD32 | 77.5% | 6380/8233 |
| 6 | Kaspersky | 75.4% | 6205/8232 |
| 7 | Ad-Aware | 75.0% | 3/4 |
| 8 | Google | 71.3% | 5866/8229 |
| 9 | Rising | 68.7% | 5655/8233 |
| 10 | Varist | 66.2% | 5443/8228 |
| 11 | Tencent | 65.3% | 5231/8007 |
| 12 | Avast | 65.0% | 5349/8229 |
| 13 | AVG | 65.0% | 5349/8228 |
| 14 | McAfeeD | 61.3% | 5038/8225 |
| 15 | huorong | 61.1% | 5027/8225 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 89 | 88.1% |
| 🪟 Windows | 8 | 7.9% |
| 🤖 Android | 1 | 1.0% |
| 🍎 macOS | 1 | 1.0% |
| 📦 Archiv | 1 | 1.0% |
| ❓ Unbekannt | 1 | 1.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 97 | 96.0% |
| MaaS-Loader | 1 | 1.0% |
| APK-Sideloading | 1 | 1.0% |
| Trojanisierte Software | 1 | 1.0% |
| Drive-By / Exploit-Kit | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🌐 MY | 51 | 50.5% |
| 2 | 🇩🇪 DE | 29 | 28.7% |
| 3 | 🇺🇸 US | 12 | 11.9% |
| 4 | 🇨🇿 CZ | 2 | 2.0% |
| 5 | 🇭🇺 HU | 2 | 2.0% |
| 6 | 🇨🇭 CH | 1 | 1.0% |
| 7 | 🇸🇬 SG | 1 | 1.0% |
| 8 | 🇳🇱 NL | 1 | 1.0% |
| 9 | 🇫🇷 FR | 1 | 1.0% |
| 10 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 27 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 26 |
| Lateral Movement | 26 |
| Command and Control | 1 |
| Collection | 1 |

<details><summary>fbd66ea44e33220307de… – Mirai | 🔴 KRITISCH 84.5/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>010e25a980f5736edeb9… – Mirai | 🔴 KRITISCH 84.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>3da8ba5b0b45b254dd2f… – Mirai | 🔴 KRITISCH 84.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>a2905ad22a665bf052c2… – Mirai | 🔴 KRITISCH 84.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>d61031228439d86a8720… – Mirai | 🔴 KRITISCH 84.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [be71faffcdf83b3cbd4e…](https://bazaar.abuse.ch/sample/be71faffcdf83b3cbd4e160f027d847d6e32980cdef55f0445fa949ef6e63f76/)

- **Familie:** Rozena
- **Erkannt von:** 47 von 73 Engines (64.4%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Gen:Variant.Rozena.85
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Gen:Variant.Rozena.85`

**Erkennende Engines (47/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Gen:Variant.Rozena.85` |
| APEX | `Malicious` |
| AVG | `Win64:MalwareX-gen [Trj]` |
| AhnLab-V3 | `Downloader/Win.VShell.R742609` |
| Antiy-AVL | `Trojan[Downloader]/Win64.Small` |
| Arcabit | `Trojan.Rozena.85` |
| Avast | `Win64:MalwareX-gen [Trj]` |
| Avira | `TR/W64.MalwareX` |
| BitDefender 🛡️ | `Gen:Variant.Rozena.85` |
| Bkav | `W32.Malware.7F2CADD` |
| CTX | `exe.unknown.rozena` |
| ClamAV | `Win.Trojan.Mikey-10034322-0` |
| CrowdStrike | `win/malicious_confidence_100% (W)` |
| Cylance | `Unsafe` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Trojan.Packed2.49347` |
| ESET-NOD32 | `Win64/Rozena.ZA trojan` |
| Elastic | `malicious (high confidence)` |
| Emsisoft | `Gen:Variant.Rozena.85 (B)` |
| F-Secure | `Trojan.TR/W64.MalwareX` |
| Fortinet | `W64/HelloKitty.PNG!tr.ransom` |
| GData | `Gen:Variant.Rozena.85` |
| Google | `Detected` |
| Ikarus | `Trojan.Win64.Shelm` |
| K7AntiVirus | `Trojan ( 005c2d751 )` |
| K7GW | `Trojan ( 005c2d751 )` |
| Kaspersky | `HEUR:Trojan.Win32.Generic` |
| Malwarebytes | `Malware.AI.2447105317` |
| MaxSecure | `Trojan.W32.290726.rozena.YR` |
| McAfeeD | `ti!BE71FAFFCDF8` |
| MicroWorld-eScan | `Gen:Variant.Rozena.85` |
| Microsoft 🛡️ | `Trojan:Win32/Mikey.HNC!MTB` |
| NANO-Antivirus | `Trojan.Win64.NetworkShellcodeLoader.lkdmtv` |
| Rising | `Trojan.Loader/x64!1.141AB (CLASSIC)` |
| SUPERAntiSpyware | `Trojan.Agent/Gen-Rozena` |
| Skyhigh | `Trojan-JAED!ACE708E0746D` |
| Sophos | `Troj/Loader-IY` |
| Symantec | `ML.Attribute.HighConfidence` |
| Tencent | `Trojan.Win64.Meterpreter.16007671` |
| TrellixENS | `Trojan-JAED!ACE708E0746D` |
| VIPRE | `Gen:Variant.Rozena.85` |
| Varist | `W64/Rozena.JN.gen!Eldorado` |
| VirIT | `Trojan.Win64.Genus.HHM` |
| Webroot | `W32.Trojan.Gen` |
| ZoneAlarm | `Troj/Loader-IY` |
| alibabacloud | `Backdoor:Win/shellcode.api(dyn)` |
| huorong | `Trojan/ShellLoader.acv` |

### [f65ec8ca75b4f186a38f…](https://bazaar.abuse.ch/sample/f65ec8ca75b4f186a38f4fcf8b74f94fe929b3acba2784f448f3bc25737bff05/)

- **Familie:** Trojan.GenericKD.82435670
- **Erkannt von:** 36 von 73 Engines (49.3%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Trojan.GenericKD.82435670
- **VT-Reputation:** 0
- **Microsoft Defender:** ✓ **JA** – `Trojan.GenericKD.82435670`

**Erkennende Engines (36/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Trojan.GenericKD.82435670` |
| AVG | `Win64:MalwareX-gen [Misc]` |
| Antiy-AVL | `Trojan/Win32.Vimditator` |
| Arcabit | `Trojan.Generic.D4E9DE56` |
| Avast | `Win64:MalwareX-gen [Misc]` |
| Avira | `TR/W64.Agent` |
| BitDefender 🛡️ | `Trojan.GenericKD.82435670` |
| CTX | `exe.trojan.generic` |
| CrowdStrike | `win/malicious_confidence_60% (W)` |
| Cynet | `Malicious (score: 99)` |
| DeepInstinct | `MALICIOUS` |
| Elastic | `malicious (high confidence)` |
| Emsisoft | `Trojan.GenericKD.82435670 (B)` |
| F-Secure | `Trojan.TR/W64.Agent` |
| GData | `Win64.Trojan.Agent.IGJWNR` |
| Google | `Detected` |
| Gridinsoft | `Risk.CoinMiner.C.sd!yf` |
| Ikarus | `Trojan.Win32.Vimditator` |
| Kaspersky | `Trojan.Win32.Vimditator.nipj` |
| MaxSecure | `Trojan.Malware.698973404.susgen` |
| McAfeeD | `ti!F65EC8CA75B4` |
| MicroWorld-eScan | `Trojan.GenericKD.82435670` |
| Microsoft 🛡️ | `Trojan:Win32/Wacatac.B!ml` |
| Paloalto | `generic.ml` |
| Rising | `Trojan.Vimditator!8.1DAF (CLOUD)` |
| Sangfor | `Virus.Win32.Save.a` |
| SentinelOne | `Static AI - Suspicious PE` |
| Skyhigh | `BehavesLike.Win64.Dropper.bh` |
| Sophos | `Mal/Generic-S` |
| Symantec | `ML.Attribute.HighConfidence` |
| TrellixENS | `Artemis!7B1B0BCDE5DE` |
| VIPRE | `Trojan.GenericKD.82435670` |
| Varist | `W64/ABlMiner.AWIF-2683` |
| Webroot | `W32.Malware.gen` |
| alibabacloud | `Backdoor:Win/CobaltStrike.FZ` |
| huorong | `HackTool/CoinMiner.w` |

### [e97da23edb112a806f41…](https://bazaar.abuse.ch/sample/e97da23edb112a806f410fbf4ab413a46b76847451cecb00714696beeeaa5c98/)

- **Familie:** VShell
- **Erkannt von:** 48 von 73 Engines (65.8%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Gen:Variant.Rozena.85
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Gen:Variant.Rozena.85`

**Erkennende Engines (48/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Gen:Variant.Rozena.85` |
| APEX | `Malicious` |
| AVG | `Win64:MalwareX-gen [Trj]` |
| AhnLab-V3 | `Downloader/Win.VShell.R742609` |
| Antiy-AVL | `Trojan[Downloader]/Win64.Small` |
| Arcabit | `Trojan.Rozena.85` |
| Avast | `Win64:MalwareX-gen [Trj]` |
| Avira | `TR/W64.MalwareX` |
| BitDefender 🛡️ | `Gen:Variant.Rozena.85` |
| Bkav | `W32.Malware.1ECC17E9` |
| CTX | `exe.unknown.rozena` |
| ClamAV | `Win.Trojan.Mikey-10034322-0` |
| CrowdStrike | `win/malicious_confidence_100% (W)` |
| Cylance | `Unsafe` |
| Cynet | `Malicious (score: 99)` |
| DeepInstinct | `MALICIOUS` |
| DrWeb | `Trojan.Packed2.49347` |
| ESET-NOD32 | `Win64/Rozena.ZA trojan` |
| Elastic | `malicious (high confidence)` |
| Emsisoft | `Gen:Variant.Rozena.85 (B)` |
| F-Secure | `Trojan.TR/W64.MalwareX` |
| Fortinet | `W64/HelloKitty.PNG!tr.ransom` |
| GData | `Gen:Variant.Rozena.85` |
| Google | `Detected` |
| Ikarus | `Trojan.Win64.Shelm` |
| K7AntiVirus | `Trojan ( 005c2d751 )` |
| K7GW | `Trojan ( 005c2d751 )` |
| Kaspersky | `HEUR:Trojan.Win32.Generic` |
| Malwarebytes | `Malware.AI.2447105317` |
| MaxSecure | `Trojan.W32.290726.rozena.YR` |
| McAfeeD | `ti!E97DA23EDB11` |
| MicroWorld-eScan | `Gen:Variant.Rozena.85` |
| Microsoft 🛡️ | `Trojan:Win32/Mikey.HNC!MTB` |
| NANO-Antivirus | `Trojan.Win64.NetworkShellcodeLoader.lkdmtv` |
| Rising | `Trojan.Loader/x64!1.141AB (CLASSIC)` |
| SUPERAntiSpyware | `Trojan.Agent/Gen-Rozena` |
| Skyhigh | `Trojan-JAED!2C47AC004C70` |
| Sophos | `Troj/Loader-IY` |
| Symantec | `ML.Attribute.HighConfidence` |
| Tencent | `Trojan.Win64.Meterpreter.16007671` |
| TrellixENS | `Trojan-JAED!2C47AC004C70` |
| VIPRE | `Gen:Variant.Rozena.85` |
| Varist | `W64/Rozena.JN.gen!Eldorado` |
| VirIT | `Trojan.Win64.Genus.HHM` |
| Webroot | `W32.Trojan.Gen` |
| ZoneAlarm | `Troj/Loader-IY` |
| alibabacloud | `Backdoor:Win/shellcode.api(dyn)` |
| huorong | `Trojan/ShellLoader.acv` |

### [c6ad8049d8845671d0d6…](https://bazaar.abuse.ch/sample/c6ad8049d8845671d0d6fe10b542305247fd1ac3b0444e3f866c60c0319aeeaf/)

- **Familie:** Shell
- **Erkannt von:** 3 von 73 Engines (4.1%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** HEUR:Trojan-Downloader.Shell.Agent.gen
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (3/73):**

| Engine | Erkannter Name |
|--------|----------------|
| DrWeb | `Linux.DownLoader.2650` |
| Kaspersky | `HEUR:Trojan-Downloader.Shell.Agent.gen` |
| huorong | `Trojan/Linux.Mirai.lr` |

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

- **VShell** (52×)
- **macho** (30×)
- **Mirai** (26×)
- **exe** (24×)
- **pe** (23×)
- **Hong Kong** (18×)
- **elf** (17×)
- **Torii** (8×)
- **Prometei** (4×)
- **Gafgyt** (3×)
- **gskill compromise** (2×)
- **vbs** (1×)
- **dll** (1×)
- **gskill** (1×)
- **HijackLoader** (1×)

## Änderungen – 24h-Vergleich

- ↓ **unbekannt** -4 (52→48)
- ↑ **Mirai** +20 (6→26)
- neu: **Prometei** (4)
- neu: **Trojan.GenericKD.82435670** (1)
- neu: **Shell** (1)
- weg: **SalatStealer** (war 16)

## Änderungen – 7d-Vergleich

- ↑ **unbekannt** +2 (46→48)
- ↑ **Mirai** +7 (19→26)
- ↑ **VShell** +17 (2→19)
- ↓ **Prometei** -4 (8→4)
- neu: **Rozena** (1)
- neu: **Trojan.GenericKD.82435670** (1)
- neu: **Shell** (1)
- weg: **SalatStealer** (war 2)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 2.687 MB |
| σ Dateigröße | 13.140 MB |
| Ø Risiko-Score | 51.3/100 |
| Ø Klassifikations-Konfidenz | 49.0% |
| Samples mit VT | 5/101 |
| Samples mit MITRE | 27/101 |
| Eindeutige Familien | 8 |
| Eindeutige Tags | 33 |
| Unbekannte Familien | 33 (32.7%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 18:48 | [c684b97add99…](https://bazaar.abuse.ch/sample/c684b97add996ecbc18ec49677ce0cdce8cd88e6af173d642310e4e6b840580a/) | `elf` | unbekannt | 43.4 | – | – | 🇩🇪DE |
| 18:48 | [00b477c0d14c…](https://bazaar.abuse.ch/sample/00b477c0d14c56d92ad17c06e465b8b72f3cc8ff76de293b0af5327f98dc3ab8/) | `exe` | VShell | 39.1 | – | – | 🌐MY |
| 18:48 | [9eedf02fcce2…](https://bazaar.abuse.ch/sample/9eedf02fcce2f1a254b8caa8827a09bad259c2b2eaae1a7a0641d31b28646b47/) | `elf` | unbekannt | 43.4 | – | – | 🇩🇪DE |
| 18:48 | [be9cfaccaa26…](https://bazaar.abuse.ch/sample/be9cfaccaa265389e0cbb99c1fe1fef7975eeb1adbd1332fd495ccf5fc1e6da4/) | `elf` | unbekannt | 43.4 | – | – | 🇩🇪DE |
| 18:47 | [e26cdd9c195d…](https://bazaar.abuse.ch/sample/e26cdd9c195dec9612a71282cab7c4e8483ecff57c1a7573ba16328b3c2e907a/) | `macho` | unbekannt | 32.7 | – | – | 🌐MY |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 04.12.2026 18:49 UTC*