# MalwareBazaar – 31.12.2026 02:17 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `0cedfa83d196e95c42e7…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **43** |
| Höchster Score | **88.3/100** – 648744d3c56a53c3… |
| Häufigste Familie | **unbekannt** (55x) |
| Häufigster Typ | **exe** (36x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 5 Samples |
| MITRE gemappt | 39 Samples |
| Ø Dateigröße | 3.95 MB (σ=7.62) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `exe` | 36 | 35.6%  ███████ |
| `elf` | 33 | 32.7%  ██████ |
| `macho` | 18 | 17.8%  ███ |
| `sh` | 5 | 5.0%   |
| `php` | 4 | 4.0%   |
| `apk` | 2 | 2.0%   |
| `zip` | 1 | 1.0%   |
| `iso` | 1 | 1.0%   |
| `js` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 55 | 54.5% |
| 2 | Mirai | 23 | 22.8% |
| 3 | njrat | 15 | 14.9% |
| 4 | Prometei | 2 | 2.0% |
| 5 | CoinMiner | 2 | 2.0% |
| 6 | Linux | 1 | 1.0% |
| 7 | ConnectWise | 1 | 1.0% |
| 8 | SideLoadMiner | 1 | 1.0% |
| 9 | RevStealer | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Botnet/IoT | 24 | 23.8% | 94% |
| Loader | 22 | 21.8% | 75% |
| Windows-Malware | 16 | 15.8% | 35% |
| RAT | 16 | 15.8% | 94% |
| Linux-Malware | 9 | 8.9% | 45% |
| Cryptominer | 4 | 4.0% | 75% |
| Andere / Unbekannt | 3 | 3.0% | 20% |
| Backdoor | 3 | 3.0% | 75% |
| Android-Malware | 2 | 2.0% | 45% |
| Infostealer | 1 | 1.0% | 75% |
| Skript/Dropper | 1 | 1.0% | 35% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 43 | 42.6% |
| 🟠 HOCH | 27 | 26.7% |
| 🟡 MITTEL | 28 | 27.7% |
| 🟢 NIEDRIG | 3 | 3.0% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [648744d3c56a53…](https://bazaar.abuse.ch/sample/648744d3c56a53c34f876007204d87b8bf30dd0e2ffc77a6abb744fcf86c6fbe/) | njrat | RAT | **88.3** | 🔴 KRITISCH | – | – | ? |
| [72ef017460abb4…](https://bazaar.abuse.ch/sample/72ef017460abb49fdeaf8459c60187aee4c4da221f0cd61ff2235475a49b005c/) | njrat | RAT | **88.3** | 🔴 KRITISCH | – | – | ? |
| [4434d1ee24240d…](https://bazaar.abuse.ch/sample/4434d1ee24240dd9fd0f8d17d70bb838c4a7cf5db71c692950eb9f13e018413a/) | njrat | RAT | **88.3** | 🔴 KRITISCH | – | – | ? |
| [b69a89b7b2066e…](https://bazaar.abuse.ch/sample/b69a89b7b2066ec98f51f3640f16b2a910db08e8c9285bb81ebf055f94a6b27b/) | njrat | RAT | **88.3** | 🔴 KRITISCH | – | – | ? |
| [c3a00bac8c03f3…](https://bazaar.abuse.ch/sample/c3a00bac8c03f3050f1039e36112221fae514a4011659b426b14ad9ab5353ce9/) | njrat | RAT | **88.3** | 🔴 KRITISCH | – | – | ? |
| [a0b225dab6d224…](https://bazaar.abuse.ch/sample/a0b225dab6d22446b32c5ba32e8898a8822a6bd0763bb0e38a7df2a227c468ba/) | njrat | RAT | **88.3** | 🔴 KRITISCH | – | – | ? |
| [dc1fa94f052302…](https://bazaar.abuse.ch/sample/dc1fa94f052302104b974f625bee7b29df9e27b34626f4b2e145fc3a08223a5f/) | njrat | RAT | **88.3** | 🔴 KRITISCH | – | – | ? |
| [05f95264c3eff1…](https://bazaar.abuse.ch/sample/05f95264c3eff16a9a2fbdd2b35f263b4460f5c0c97edcabe9c11483d3174e66/) | njrat | RAT | **88.3** | 🔴 KRITISCH | – | – | ? |
| [0818ee5c5f5ef0…](https://bazaar.abuse.ch/sample/0818ee5c5f5ef00db58badc6c75bf73bc27a2c586c343d1e3789478b216c835f/) | njrat | RAT | **88.3** | 🔴 KRITISCH | – | – | ? |
| [0dae1edc1f2b82…](https://bazaar.abuse.ch/sample/0dae1edc1f2b827f317eb9df040a12c412e4fa5fd4da85d0931b019767ee212d/) | njrat | RAT | **88.3** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.0% Erkennungsrate (6921/8549 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.0% | 6921/8549 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.4% | 6613/8549 |
| 6 | Ad-Aware | 75.0% | 3/4 |
| 7 | Kaspersky | 74.6% | 6381/8548 |
| 8 | Google | 71.3% | 6091/8545 |
| 9 | Tamiza | 68.8% | 172/250 |
| 10 | Rising | 68.6% | 5861/8549 |
| 11 | Varist | 65.9% | 5632/8544 |
| 12 | Tencent | 64.9% | 5403/8323 |
| 13 | AVG | 64.7% | 5524/8544 |
| 14 | Avast | 64.6% | 5524/8545 |
| 15 | huorong | 61.2% | 5223/8540 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 42 | 41.6% |
| 🪟 Windows | 36 | 35.6% |
| 🍎 macOS | 18 | 17.8% |
| 🤖 Android | 2 | 2.0% |
| 🌐 Web | 1 | 1.0% |
| 📦 Archiv | 1 | 1.0% |
| ❓ Unbekannt | 1 | 1.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 61 | 60.4% |
| MaaS-Loader | 20 | 19.8% |
| Trojanisierte Software | 13 | 12.9% |
| Drive-By / Exploit-Kit | 4 | 4.0% |
| APK-Sideloading | 2 | 2.0% |
| C2 / Nachladen | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇺🇸 US | 58 | 57.4% |
| 2 | 🇩🇪 DE | 26 | 25.7% |
| 3 | 🇨🇦 CA | 7 | 6.9% |
| 4 | 🇨🇿 CZ | 3 | 3.0% |
| 5 | 🇯🇵 JP | 2 | 2.0% |
| 6 | 🇨🇭 CH | 1 | 1.0% |
| 7 | 🇪🇸 ES | 1 | 1.0% |
| 8 | 🇫🇷 FR | 1 | 1.0% |
| 9 | 🇳🇱 NL | 1 | 1.0% |
| 10 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 39 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 23 |
| Lateral Movement | 23 |
| Command and Control | 15 |
| Collection | 15 |
| Impact | 1 |
| Execution | 1 |

<details><summary>648744d3c56a53c34f87… – njrat | 🔴 KRITISCH 88.3/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>72ef017460abb49fdeaf… – njrat | 🔴 KRITISCH 88.3/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>4434d1ee24240dd9fd0f… – njrat | 🔴 KRITISCH 88.3/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>b69a89b7b2066ec98f51… – njrat | 🔴 KRITISCH 88.3/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>c3a00bac8c03f3050f10… – njrat | 🔴 KRITISCH 88.3/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [4b74f02a3e9dfe4b4437…](https://bazaar.abuse.ch/sample/4b74f02a3e9dfe4b443706d4b6c2e936fa0d8274517e0276793364fc784d6c26/)

- **Familie:** Linux
- **Erkannt von:** 35 von 75 Engines (46.7%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Trojan.Linux.Mozi.19
- **VT-Reputation:** 0
- **Microsoft Defender:** ✓ **JA** – `Trojan.Linux.Mozi.19`

**Erkennende Engines (35/75):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Trojan.Linux.Mozi.19` |
| AVG | `ELF:Agent-BCV [Trj]` |
| AhnLab-V3 | `Trojan/Linux.Truncpx.26372` |
| Antiy-AVL | `Trojan[Backdoor]/Linux.Mirai` |
| Arcabit | `Trojan.Linux.Mozi.19` |
| Avast | `ELF:Agent-BCV [Trj]` |
| Avast-Mobile | `ELF:Agent-BCV [Trj]` |
| Avira | `TR/LINUX.Agent.BCV` |
| BitDefender 🛡️ | `Trojan.Linux.Mozi.19` |
| CTX | `elf.trojan.mirai` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.Mirai.4873` |
| Emsisoft | `Trojan.Linux.Mozi.19 (B)` |
| F-Secure | `Trojan.TR/LINUX.Agent.BCV` |
| Fortinet | `ELF/Mirai.B!tr` |
| GData | `Trojan.Linux.Mozi.19` |
| Google | `Detected` |
| Jiangmin | `Backdoor.Linux.fiyg` |
| Lionic | `Trojan.Linux.Mirai.K!c` |
| McAfeeD | `ti!4B74F02A3E9D` |
| MicroWorld-eScan | `Trojan.Linux.Mozi.19` |
| Microsoft 🛡️ | `Trojan:Win32/Bluteal!rfn` |
| Rising | `Trojan.Agent/Linux!8.13268 (CLOUD)` |
| Skyhigh | `GenericRXMU-WP!AF9033239EEA` |
| Sophos | `Mal/Generic-S` |
| Symantec | `Linux.Mirai` |
| Tencent | `Malware.Linux.Generic.1c042d9a` |
| TrellixENS | `GenericRXMU-WP!AF9033239EEA` |
| VBA32 | `Trojan.Linux.Mirai` |
| VIPRE | `Trojan.Linux.Mozi.19` |
| Varist | `E32/ABTrojan.DYKX-` |
| VirIT | `Linux.Mirai.HFL` |
| Zillya | `Trojan.Mirai.Linux.89059` |
| alibabacloud | `DDoS:Linux/Mirai.wfhjt` |
| huorong | `Trojan/Linux.Agent.cp` |

### [178c85488b75512e6e83…](https://bazaar.abuse.ch/sample/178c85488b75512e6e839badc00e5c1fd929f3d8f59a56561c8d70adbba32b80/)

- **Familie:** Mirai
- **Erkannt von:** 26 von 74 Engines (35.1%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:Mirai-COW [Trj]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (26/74):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:Mirai-COW [Trj]` |
| Antiy-AVL | `Trojan/Linux.Mirai` |
| Avast | `ELF:Mirai-COW [Trj]` |
| Avast-Mobile | `ELF:Mirai-COW [Trj]` |
| Avira | `TR/LINUX.Mirai.COW` |
| Cynet | `Malicious (score: 99)` |
| ESET-NOD32 | `Linux/Mirai_AGen.AGF trojan` |
| Elastic | `Linux.Generic.Threat` |
| F-Secure | `Trojan.TR/LINUX.Mirai.COW` |
| Fortinet | `ELF/Mirai_AGen.AIH!tr` |
| Google | `Detected` |
| Ikarus | `Linux.Bot` |
| Lionic | `Trojan.Linux.Mirai.K!c` |
| McAfeeD | `Trojan:Linux/Mirai.ERC` |
| Microsoft 🛡️ | `Trojan:Linux/Mirai.Z!MTB` |
| Rising | `Backdoor.Mirai/Linux!1.11724 (CLASSIC)` |
| Sangfor | `Trojan.Linux.Mirai.Vq0p` |
| SentinelOne | `Static AI - Malicious ELF` |
| Sophos | `Mal/Generic-S` |
| Symantec | `Linux.Mirai` |
| Tamiza | `Backdoor:Linux/Gafgyt.B` |
| Tencent | `Linux.Trojan.Linux.Njgl` |
| TrendMicro | `Backdoor.Linux.MIRAI.USBLLV26` |
| Varist | `E32/Mirai.DK.gen!Eldorado` |
| alibabacloud | `Backdoor:Linux/Mirai.CV#` |
| huorong | `Trojan/Linux.Mirai.pd` |

### [dd91e1075b37f1816da5…](https://bazaar.abuse.ch/sample/dd91e1075b37f1816da54fa2439a4804864458a3c4873d13cff1461b281c77ef/)

- **Familie:** Mirai
- **Erkannt von:** 22 von 74 Engines (29.7%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Trojan.Linux.Mirai.39504586
- **VT-Reputation:** 0
- **Microsoft Defender:** ✓ **JA** – `Trojan.Linux.Mirai.39504586`

**Erkennende Engines (22/74):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Trojan.Linux.Mirai.39504586` |
| Antiy-AVL | `Trojan[Backdoor]/Linux.Mirai` |
| Arcabit | `Trojan.Linux.Mirai.D25ACACA` |
| BitDefender 🛡️ | `Trojan.Linux.Mirai.39504586` |
| CTX | `elf.trojan.mirai` |
| ESET-NOD32 | `Linux/Mirai_AGen.AGF trojan` |
| Emsisoft | `Trojan.Linux.Mirai.39504586 (B)` |
| Fortinet | `ELF/Mirai_AGen.AIH!tr` |
| GData | `Trojan.Linux.Mirai.39504586` |
| Google | `Detected` |
| Ikarus | `Trojan.Linux.Mirai` |
| Lionic | `Trojan.ELF.Mirai.4!c` |
| McAfeeD | `Trojan:Linux/Mirai.ERC` |
| MicroWorld-eScan | `Trojan.Linux.Mirai.39504586` |
| Microsoft 🛡️ | `Backdoor:Linux/Mirai.HQ!MTB` |
| Rising | `Backdoor.Mirai/Linux!1.14F4B (CLASSIC)` |
| Sangfor | `Suspicious.Linux.Save.a` |
| Sophos | `Mal/Generic-S` |
| Tamiza | `Backdoor:Linux/Gafgyt.B` |
| VIPRE | `Trojan.Linux.Mirai.39504586` |
| Varist | `E32/Mirai.AT.gen!Eldorado` |
| huorong | `Trojan/Linux.Mirai.pd` |

### [86a5125d112696673d90…](https://bazaar.abuse.ch/sample/86a5125d112696673d90aaa57e31f34e1708fd79074d0c27e94818f5c8fae927/)

- **Familie:** njrat
- **Erkannt von:** 34 von 74 Engines (46.0%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Gen:Variant.Yogi.187889
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Gen:Variant.Yogi.187889`

**Erkennende Engines (34/74):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Gen:Variant.Yogi.187889` |
| AVG | `Win32:MalwareX-gen [Spy]` |
| AhnLab-V3 | `Trojan/Win.Generic.C6007158` |
| Arcabit | `Trojan.Yogi.D2DDF1` |
| Avast | `Win32:MalwareX-gen [Spy]` |
| Avira | `TR/W32.MalwareX` |
| BitDefender 🛡️ | `Gen:Variant.Yogi.187889` |
| Bkav | `W32.Malware.67B4CDD6` |
| CTX | `exe.unknown.yogi` |
| ClamAV | `Win.Trojan.AsyncRAT-9942197-0` |
| CrowdStrike | `win/malicious_confidence_70% (D)` |
| Cylance | `Unsafe` |
| DeepInstinct | `MALICIOUS` |
| ESET-NOD32 | `MSIL/AzaleaRat.A trojan` |
| Elastic | `malicious (high confidence)` |
| Emsisoft | `Gen:Variant.Yogi.187889 (B)` |
| F-Secure | `Trojan.TR/W32.MalwareX` |
| GData | `Gen:Variant.Yogi.187889` |
| Google | `Detected` |
| Ikarus | `HackTool.Win64.JPotato` |
| Kaspersky | `HEUR:Trojan.Win32.Generic` |
| Malwarebytes | `Malware.AI.4115490693` |
| MaxSecure | `Spy.W32.M231122.Noon.gen.YR` |
| MicroWorld-eScan | `Gen:Variant.Yogi.187889` |
| Microsoft 🛡️ | `HackTool:Win32/JuicyPotato.F!dha` |
| Sangfor | `Trojan.Win32.Save.a` |
| SentinelOne | `Static AI - Malicious PE` |
| Sophos | `Mal/MSIL-AZ` |
| Symantec | `ML.Attribute.HighConfidence` |
| Tamiza | `Trojan:MSIL/SpyStealer.T3` |
| VIPRE | `Gen:Variant.Yogi.187889` |
| VirIT | `Trojan.Win32.MSIL_Heur.B` |
| ZoneAlarm | `Mal/MSIL-AZ` |
| huorong | `TrojanDropper/MSIL.Injector.a` |

### [0cedfa83d196e95c42e7…](https://bazaar.abuse.ch/sample/0cedfa83d196e95c42e73855e847d3f890937b06690ebaee3ea26c7c65b05c1c/) ⭐ **WOCHEN-SAMPLE**

- **Familie:** RevStealer
- **Erkannt von:** 19 von 74 Engines (25.7%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Win64:MalwareX-gen [Misc]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (19/74):**

| Engine | Erkannter Name |
|--------|----------------|
| APEX | `Malicious` |
| AVG | `Win64:MalwareX-gen [Misc]` |
| AhnLab-V3 | `Packed/Win.MalwareX-gen.R815690` |
| Avast | `Win64:MalwareX-gen [Misc]` |
| Avira | `TR/W64.Agent` |
| Bkav | `W32.Malware.5B97FC28` |
| CrowdStrike | `win/malicious_confidence_90% (D)` |
| Cylance | `Unsafe` |
| Cynet | `Malicious (score: 99)` |
| ESET-NOD32 | `Win64/Packed.VMProtect.AC suspicious application` |
| Elastic | `malicious (high confidence)` |
| F-Secure | `Trojan.TR/W64.Agent` |
| Google | `Detected` |
| Ikarus | `Trojan-Spy.Win64.Agent` |
| Malwarebytes | `VMProtect.Trojan.MalPack.DDS` |
| Rising | `Trojan.Convagent!8.12323 (TFE:5:SZGnL9YSXyM)` |
| SentinelOne | `Static AI - Suspicious PE` |
| Symantec | `ML.Attribute.HighConfidence` |
| Tamiza | `ML:Win64/Generic.T5` |


## Top Tags

- **exe** (35×)
- **elf** (33×)
- **Mirai** (23×)
- **loader** (19×)
- **ClickFix** (18×)
- **Foxveil** (18×)
- **Mach-O** (18×)
- **macho** (18×)
- **macOS** (18×)
- **Torii** (17×)
- **njrat** (15×)
- **.NET** (13×)
- **MSIL** (13×)
- **honeypot** (11×)
- **cowrie** (6×)

## Änderungen – 24h-Vergleich

- ↑ **unbekannt** +11 (44→55)
- ↓ **Mirai** -22 (45→23)
- ↑ **njrat** +14 (1→15)
- ↓ **Prometei** -1 (3→2)
- ↑ **CoinMiner** +1 (1→2)
- neu: **Linux** (1)
- neu: **ConnectWise** (1)
- neu: **SideLoadMiner** (1)
- weg: **Snowlight** (war 2)

## Änderungen – 7d-Vergleich

- ↑ **unbekannt** +4 (51→55)
- ↓ **Mirai** -11 (34→23)
- ↑ **njrat** +13 (2→15)
- ↓ **Prometei** -2 (4→2)
- ↑ **CoinMiner** +1 (1→2)
- neu: **Linux** (1)
- neu: **SideLoadMiner** (1)
- neu: **RevStealer** (1)
- weg: **Snowlight** (war 2)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 3.947 MB |
| σ Dateigröße | 7.624 MB |
| Ø Risiko-Score | 67.6/100 |
| Ø Klassifikations-Konfidenz | 70.8% |
| Samples mit VT | 5/101 |
| Samples mit MITRE | 39/101 |
| Eindeutige Familien | 9 |
| Eindeutige Tags | 55 |
| Unbekannte Familien | 3 (3.0%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 02:14 | [1c1e9dfb91f8…](https://bazaar.abuse.ch/sample/1c1e9dfb91f8d0e9f133bd6d8d5ee9efc112a0b13bcc3a2bed02986670a7ecab/) | `elf` | Prometei | 43.3 | – | – | 🇩🇪DE |
| 02:13 | [2486921d85a5…](https://bazaar.abuse.ch/sample/2486921d85a51ef118578c84dd3d9f9f269d5b348caf540c0ec45dcd178d929e/) | `elf` | Mirai | 84.5 | – | – | 🇩🇪DE |
| 02:10 | [ebec29fb295f…](https://bazaar.abuse.ch/sample/ebec29fb295f3e40c625468713c19eb00aad7245099f1e4dbe871fa226dd912d/) | `elf` | Prometei | 43.3 | – | – | 🇩🇪DE |
| 02:09 | [4b74f02a3e9d…](https://bazaar.abuse.ch/sample/4b74f02a3e9dfe4b443706d4b6c2e936fa0d8274517e0276793364fc784d6c26/) | `elf` | Linux | 67.9 | 46.7% | 🟠 MÄSSIG ERKANNT | 🇺🇸US |
| 02:09 | [29358960043d…](https://bazaar.abuse.ch/sample/29358960043d7e054a002c38f1ce1bcf199b0bdb839624dcc56950717217dd9e/) | `elf` | Mirai | 84.4 | – | – | 🇩🇪DE |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 31.12.2026 02:17 UTC*