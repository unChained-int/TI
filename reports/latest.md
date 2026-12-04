# MalwareBazaar – 04.12.2026 09:36 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `8c7f234429d2abf24af3…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **27** |
| Höchster Score | **89.6/100** – fa164efe3a75690b… |
| Häufigste Familie | **unbekannt** (52x) |
| Häufigster Typ | **zip** (40x) |
| Hauptplattform | **Archiv** |
| VT-angereichert | 5 Samples |
| MITRE gemappt | 9 Samples |
| Ø Dateigröße | 2.46 MB (σ=5.12) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `zip` | 40 | 39.6%  ███████ |
| `exe` | 31 | 30.7%  ██████ |
| `macho` | 16 | 15.8%  ███ |
| `elf` | 8 | 7.9%  █ |
| `js` | 3 | 3.0%   |
| `sh` | 1 | 1.0%   |
| `ps1` | 1 | 1.0%   |
| `dll` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 52 | 51.5% |
| 2 | VShell | 19 | 18.8% |
| 3 | SalatStealer | 16 | 15.8% |
| 4 | Mirai | 6 | 5.9% |
| 5 | Rozena | 1 | 1.0% |
| 6 | NanoCore | 1 | 1.0% |
| 7 | RemcosRAT | 1 | 1.0% |
| 8 | VIPKeylogger | 1 | 1.0% |
| 9 | NeedleStealer | 1 | 1.0% |
| 10 | QuasarRAT | 1 | 1.0% |
| 11 | PatchworkRAT | 1 | 1.0% |
| 12 | njrat | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Andere / Unbekannt | 41 | 40.6% | 20% |
| Windows-Malware | 25 | 24.8% | 35% |
| Infostealer | 17 | 16.8% | 75% |
| Botnet/IoT | 6 | 5.9% | 95% |
| RAT | 5 | 5.0% | 91% |
| Trojaner | 3 | 3.0% | 65% |
| Linux-Malware | 2 | 2.0% | 45% |
| Skript/Dropper | 1 | 1.0% | 35% |
| Spyware | 1 | 1.0% | 75% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 27 | 26.7% |
| 🟠 HOCH | 5 | 5.0% |
| 🟡 MITTEL | 28 | 27.7% |
| 🟢 NIEDRIG | 41 | 40.6% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [fa164efe3a7569…](https://bazaar.abuse.ch/sample/fa164efe3a75690be07d093b410f9fb1f02f13d2c4bce78fec4e0295cb46c93e/) | NanoCore | RAT | **89.6** | 🔴 KRITISCH | – | – | ? |
| [fac711b7c9a676…](https://bazaar.abuse.ch/sample/fac711b7c9a676cfd1f2d2bd68f62823f73a3a05d6e748b2970d111e5fe46bb7/) | RemcosRAT | RAT | **89.3** | 🔴 KRITISCH | – | – | ? |
| [99af526f8ca058…](https://bazaar.abuse.ch/sample/99af526f8ca058a63b7aa2e2ed497f3c4dd3ec7e115964d374dd6321650bff8d/) | QuasarRAT | RAT | **89.2** | 🔴 KRITISCH | – | – | ? |
| [e23f39e4600f04…](https://bazaar.abuse.ch/sample/e23f39e4600f0488431b9873870d55b32c5959fc394e515f90d2add4c669021b/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [22cafcc19d858c…](https://bazaar.abuse.ch/sample/22cafcc19d858c270483b7c9f26753cea8738e1a48724dcee0d4a13e9b6547c2/) | Mirai | Botnet/IoT | **84.3** | 🔴 KRITISCH | – | – | ? |
| [ef1a5e05046a91…](https://bazaar.abuse.ch/sample/ef1a5e05046a91a14115d303426f583977c427ab86b3a7cde3413dab90d9e730/) | Mirai | Botnet/IoT | **84.3** | 🔴 KRITISCH | – | – | ? |
| [9bb87dfeff0a21…](https://bazaar.abuse.ch/sample/9bb87dfeff0a21a02d79e35d15d496c4c48391fcb1d15ce71cec3ee22d586643/) | Mirai | Botnet/IoT | **84.3** | 🔴 KRITISCH | – | – | ? |
| [33a25ccab4548b…](https://bazaar.abuse.ch/sample/33a25ccab4548b776555a0469ca9d89ee1185d12d030e89f9a0f9544d282c3f8/) | Mirai | Botnet/IoT | **84.3** | 🔴 KRITISCH | – | – | ? |
| [d9f766984cdfb8…](https://bazaar.abuse.ch/sample/d9f766984cdfb8d9ecfde5200f535ac61606c1f906d20ab5cda15cf766fa6443/) | Mirai | Botnet/IoT | **84.3** | 🔴 KRITISCH | – | – | ? |
| [d3d30074ac3b4e…](https://bazaar.abuse.ch/sample/d3d30074ac3b4e32fc968f3507fb4f57d72a6e8fdfc39265f893180cb1d0e1ce/) | SalatStealer | Infostealer | **82.2** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.2% Erkennungsrate (6679/8228 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.0% | 23/25 |
| 2 | Microsoft 🛡️ | 81.2% | 6679/8228 |
| 3 | McAfee-GW-Edition | 80.0% | 4/5 |
| 4 | MAX | 80.0% | 8/10 |
| 5 | ESET-NOD32 | 77.5% | 6377/8228 |
| 6 | Kaspersky | 75.4% | 6200/8227 |
| 7 | Ad-Aware | 75.0% | 3/4 |
| 8 | Google | 71.3% | 5862/8224 |
| 9 | Rising | 68.7% | 5651/8228 |
| 10 | Varist | 66.1% | 5439/8223 |
| 11 | Tencent | 65.3% | 5228/8002 |
| 12 | Avast | 65.0% | 5346/8224 |
| 13 | AVG | 65.0% | 5346/8223 |
| 14 | McAfeeD | 61.2% | 5034/8220 |
| 15 | huorong | 61.1% | 5022/8220 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 📦 Archiv | 40 | 39.6% |
| 🐧 Linux | 28 | 27.7% |
| 🍎 macOS | 16 | 15.8% |
| 🪟 Windows | 15 | 14.9% |
| ❓ Unbekannt | 2 | 2.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 98 | 97.0% |
| Drive-By / Exploit-Kit | 3 | 3.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇺🇸 US | 44 | 43.6% |
| 2 | 🌐 MY | 42 | 41.6% |
| 3 | 🇩🇪 DE | 9 | 8.9% |
| 4 | 🇫🇷 FR | 3 | 3.0% |
| 5 | 🇳🇱 NL | 2 | 2.0% |
| 6 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 9 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 6 |
| Lateral Movement | 6 |
| Command and Control | 3 |
| Collection | 2 |
| Exfiltration | 1 |

<details><summary>fac711b7c9a676cfd1f2… – RemcosRAT | 🔴 KRITISCH 89.3/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>99af526f8ca058a63b7a… – QuasarRAT | 🔴 KRITISCH 89.2/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1219](https://attack.mitre.org/techniques/T1219/) | Remote Access Software |
| Exfiltration | [T1041](https://attack.mitre.org/techniques/T1041/) | Exfiltration Over C2 Channel |

</details>
<details><summary>e23f39e4600f0488431b… – Mirai | 🔴 KRITISCH 84.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>22cafcc19d858c270483… – Mirai | 🔴 KRITISCH 84.3/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [13dea0df0eb9e0c5cd2e…](https://bazaar.abuse.ch/sample/13dea0df0eb9e0c5cd2e3e904ff4d9dd9d0db7d297b79a02280d399c9b7fa538/)

- **Familie:** Rozena
- **Erkannt von:** 48 von 73 Engines (65.8%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Gen:Variant.Rozena.85
- **VT-Reputation:** 0
- **Microsoft Defender:** ✓ **JA** – `Gen:Variant.Rozena.85`

**Erkennende Engines (48/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Gen:Variant.Rozena.85` |
| APEX | `Malicious` |
| AVG | `Win64:MalwareX-gen [Trj]` |
| AhnLab-V3 | `Trojan/Win.Generic.R706966` |
| Antiy-AVL | `Trojan[Downloader]/Win64.Small` |
| Arcabit | `Trojan.Rozena.85` |
| Avast | `Win64:MalwareX-gen [Trj]` |
| Avira | `TR/W64.MalwareX` |
| BitDefender 🛡️ | `Gen:Variant.Rozena.85` |
| Bkav | `W32.Malware.52DC6ABA` |
| CTX | `exe.unknown.rozena` |
| ClamAV | `Win.Malware.Mikey-10044490-0` |
| CrowdStrike | `win/malicious_confidence_100% (W)` |
| Cylance | `Unsafe` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Trojan.DownLoader48.12277` |
| ESET-NOD32 | `Win64/Rozena.ZA trojan` |
| Elastic | `malicious (high confidence)` |
| Emsisoft | `Gen:Variant.Rozena.85 (B)` |
| F-Secure | `Trojan.TR/W64.MalwareX` |
| Fortinet | `W64/HelloKitty.PNG!tr.ransom` |
| GData | `Gen:Variant.Rozena.85` |
| Google | `Detected` |
| Ikarus | `Trojan.Win64.Shelm` |
| Jiangmin | `Trojan.Generic.hsgtv` |
| K7AntiVirus | `Trojan ( 005c2d751 )` |
| K7GW | `Trojan ( 005c2d751 )` |
| Kaspersky | `HEUR:Trojan.Win32.Generic` |
| Malwarebytes | `Trojan.ShellCode.Generic` |
| MaxSecure | `Trojan.W64.040826.Cerbu.Rozena.YR` |
| McAfeeD | `ti!13DEA0DF0EB9` |
| MicroWorld-eScan | `Gen:Variant.Rozena.85` |
| Microsoft 🛡️ | `Trojan:Win32/Mikey.HNC!MTB` |
| NANO-Antivirus | `Trojan.Win64.NetworkShellcodeLoader.lkdmtv` |
| Rising | `Backdoor.VShell/x64!1.13127 (CLASSIC)` |
| SUPERAntiSpyware | `Trojan.Agent/Gen-Mikey` |
| Skyhigh | `Trojan-JAED!82314937F7E2` |
| Sophos | `Troj/Loader-IY` |
| Symantec | `ML.Attribute.HighConfidence` |
| Tencent | `Trojan.Win32.Rozena.cbq` |
| TrellixENS | `Trojan-JAED!82314937F7E2` |
| VIPRE | `Gen:Variant.Rozena.85` |
| Varist | `W64/Rozena.IC.gen!Eldorado` |
| VirIT | `Trojan.Win64.Genus.GAI` |
| Webroot | `Win.Trojan.Gen` |
| ZoneAlarm | `Troj/Loader-IY` |
| alibabacloud | `Trojan:Win/Rozena.7352d04f` |
| huorong | `TrojanDownloader/Small.hr` |

### [cd617a77f2ec7355d2bc…](https://bazaar.abuse.ch/sample/cd617a77f2ec7355d2bc5ff4d0fc6cb17718d5364f9ba864acc3894f9f01e35d/)

- **Familie:** VShell
- **Erkannt von:** 50 von 73 Engines (68.5%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Gen:Variant.Rozena.85
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Gen:Variant.Rozena.85`

**Erkennende Engines (50/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Gen:Variant.Rozena.85` |
| APEX | `Malicious` |
| AVG | `Win32:MalwareX-gen [Trj]` |
| AhnLab-V3 | `Trojan/Win.Generic.C5508256` |
| Antiy-AVL | `Trojan[Downloader]/Win64.Small` |
| Arcabit | `Trojan.Rozena.85` |
| Avast | `Win32:MalwareX-gen [Trj]` |
| Avira | `TR/W32.MalwareX` |
| BitDefender 🛡️ | `Gen:Variant.Rozena.85` |
| Bkav | `W32.Malware.A6DC0362` |
| CTX | `exe.unknown.rozena` |
| ClamAV | `Win.Trojan.Mikey-10038331-0` |
| CrowdStrike | `win/malicious_confidence_100% (W)` |
| Cylance | `Unsafe` |
| Cynet | `Malicious (score: 100)` |
| DeepInstinct | `MALICIOUS` |
| DrWeb | `Trojan.Siggen33.25221` |
| ESET-NOD32 | `Win64/Rozena.ZA trojan` |
| Elastic | `malicious (high confidence)` |
| Emsisoft | `Gen:Variant.Rozena.85 (B)` |
| F-Secure | `Trojan.TR/W32.MalwareX` |
| Fortinet | `W32/Rozena.ZA!tr` |
| GData | `Win32.Trojan.Loader.Q` |
| Google | `Detected` |
| Ikarus | `Trojan-Downloader.Win64.Small` |
| Jiangmin | `Trojan.Generic.hscze` |
| K7AntiVirus | `Trojan ( 001203481 )` |
| K7GW | `Trojan ( 001203481 )` |
| Kaspersky | `HEUR:Trojan.Win32.Generic` |
| MaxSecure | `Downloader.W32.180226.Snowlight.YR` |
| McAfeeD | `ti!CD617A77F2EC` |
| MicroWorld-eScan | `Gen:Variant.Rozena.85` |
| Microsoft 🛡️ | `Trojan:Win32/Mikey.HNC!MTB` |
| NANO-Antivirus | `Virus.Win32.Gen.ccmw` |
| Rising | `Backdoor.VShell!1.13126 (CLASSIC)` |
| SUPERAntiSpyware | `Trojan.Agent/Gen-Mikey` |
| Skyhigh | `VShell-JCAC!18092A44842A` |
| Sophos | `Troj/Loader-IY` |
| Symantec | `ML.Attribute.HighConfidence` |
| Tencent | `Trojan.Win32.Rozena.hj` |
| Trapmine | `suspicious.low.ml.score` |
| TrellixENS | `VShell-JCAC!18092A44842A` |
| VBA32 | `Trojan.Rozena` |
| VIPRE | `Gen:Variant.Rozena.85` |
| Varist | `W32/Rozena.JO.gen!Eldorado` |
| VirIT | `Trojan.Win32.Genus.ZQO` |
| Webroot | `W32.Trojan.Gen` |
| ZoneAlarm | `Troj/Loader-IY` |
| alibabacloud | `Backdoor:Win/shellcode.api(dyn)` |
| huorong | `Trojan/Fake.ao` |

### [2c691ee9e5dc5df9cb27…](https://bazaar.abuse.ch/sample/2c691ee9e5dc5df9cb27335aa35c8ea32d4d2373678ecc376888370d80b74ba6/)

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
| AhnLab-V3 | `Trojan/Win.Generic.R706966` |
| Antiy-AVL | `Trojan[Downloader]/Win64.Small` |
| Arcabit | `Trojan.Rozena.85` |
| Avast | `Win64:MalwareX-gen [Trj]` |
| Avira | `TR/W64.MalwareX` |
| BitDefender 🛡️ | `Gen:Variant.Rozena.85` |
| Bkav | `W32.Malware.4F601D10` |
| CTX | `exe.unknown.rozena` |
| ClamAV | `Win.Malware.Mikey-10044490-0` |
| CrowdStrike | `win/malicious_confidence_100% (W)` |
| Cylance | `Unsafe` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Trojan.DownLoader48.12277` |
| ESET-NOD32 | `Win64/Rozena.ZA trojan` |
| Elastic | `malicious (high confidence)` |
| Emsisoft | `Gen:Variant.Rozena.85 (B)` |
| F-Secure | `Trojan.TR/W64.MalwareX` |
| Fortinet | `W64/HelloKitty.PNG!tr.ransom` |
| GData | `Gen:Variant.Rozena.85` |
| Google | `Detected` |
| Ikarus | `Trojan.Win64.Shelm` |
| Jiangmin | `Trojan.Generic.hsgtv` |
| K7AntiVirus | `Trojan ( 005c2d751 )` |
| K7GW | `Trojan ( 005c2d751 )` |
| Kaspersky | `HEUR:Trojan.Win32.Generic` |
| Malwarebytes | `Trojan.ShellCode.Generic` |
| MaxSecure | `Trojan.W64.040826.Cerbu.Rozena.YR` |
| McAfeeD | `ti!2C691EE9E5DC` |
| MicroWorld-eScan | `Gen:Variant.Rozena.85` |
| Microsoft 🛡️ | `Trojan:Win32/Mikey.HNC!MTB` |
| NANO-Antivirus | `Trojan.Win64.NetworkShellcodeLoader.lkdmtv` |
| Rising | `Backdoor.VShell/x64!1.13127 (CLASSIC)` |
| SUPERAntiSpyware | `Trojan.Agent/Gen-Mikey` |
| Skyhigh | `Trojan-JAED!F072F6E93CC8` |
| Sophos | `Troj/Loader-IY` |
| Symantec | `ML.Attribute.HighConfidence` |
| Tencent | `Trojan.Win32.Rozena.cbq` |
| TrellixENS | `Trojan-JAED!F072F6E93CC8` |
| VIPRE | `Gen:Variant.Rozena.85` |
| Varist | `W64/Rozena.IC.gen!Eldorado` |
| VirIT | `Trojan.Win64.Genus.GAI` |
| Webroot | `Win.Trojan.Gen` |
| ZoneAlarm | `Troj/Loader-IY` |
| alibabacloud | `Trojan:Win/Rozena.7352d04f` |
| huorong | `TrojanDownloader/Small.hr` |

### [45ea0fa2f42936ae8888…](https://bazaar.abuse.ch/sample/45ea0fa2f42936ae8888676cd153473a602cc3b1b4755d910fea737971a35f4f/)

- **Familie:** PatchworkRAT
- **Erkannt von:** 38 von 73 Engines (52.0%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Gen:Variant.Yogi.115288
- **VT-Reputation:** -63
- **Microsoft Defender:** ✓ **JA** – `Gen:Variant.Yogi.115288`

**Erkennende Engines (38/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Gen:Variant.Yogi.115288` |
| AVG | `Win32:MalwareX-gen [Cryp]` |
| AhnLab-V3 | `Trojan/Win.Generic.C5949442` |
| Antiy-AVL | `Trojan/Win32.GenKryptik` |
| Arcabit | `Trojan.Yogi.D1C258` |
| Avast | `Win32:MalwareX-gen [Cryp]` |
| Avira | `TR/W32.MalwareX` |
| BitDefender 🛡️ | `Gen:Variant.Yogi.115288` |
| CTX | `dll.unknown.yogi` |
| Cylance | `Unsafe` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Trojan.Packed2.52011` |
| ESET-NOD32 | `Win32/GenKryptik.HUWM trojan` |
| Elastic | `malicious (high confidence)` |
| Emsisoft | `Gen:Variant.Yogi.115288 (B)` |
| F-Secure | `Trojan.TR/W32.MalwareX` |
| GData | `Gen:Variant.Yogi.115288` |
| Google | `Detected` |
| Ikarus | `Trojan.Win32.Krypt` |
| K7AntiVirus | `Trojan ( 006e7ae41 )` |
| K7GW | `Trojan ( 006e7ae41 )` |
| Lionic | `Trojan.Win32.Generic.4!c` |
| MaxSecure | `Trojan.Malware.722239728.susgen` |
| McAfeeD | `ti!45EA0FA2F429` |
| MicroWorld-eScan | `Gen:Variant.Yogi.115288` |
| Microsoft 🛡️ | `Trojan:Win32/Wacatac.B!ml` |
| Paloalto | `generic.ml` |
| Rising | `Trojan.Kryptik!8.8 (CLOUD)` |
| Skyhigh | `BehavesLike.Win32.Trojan.cc` |
| Sophos | `Mal/Generic-S` |
| Symantec | `ML.Attribute.HighConfidence` |
| Tencent | `Malware.Win32.Gencirc.14b5b412` |
| TrellixENS | `Artemis!4A34B195F4E4` |
| TrendMicro-HouseCall | `Trojan.Win32.GENKRYPTIK.USBLIP26` |
| VIPRE | `Gen:Variant.Yogi.115288` |
| Varist | `W32/ABTrojan.WRSH-0545` |
| ViRobot | `Trojan.Win.Z.Agent.872625` |
| alibabacloud | `Trojan:Win/Wacatac.B9nj` |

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

- **github** (41×)
- **zip** (40×)
- **zipexec** (40×)
- **exe** (31×)
- **VShell** (19×)
- **SalatStealer** (16×)
- **macho** (16×)
- **US** (15×)
- **elf** (8×)
- **Mirai** (6×)
- **js** (3×)
- **sh** (1×)
- **NanoCore** (1×)
- **RAT** (1×)
- **cowrie** (1×)

## Änderungen – 24h-Vergleich

- ↑ **unbekannt** +18 (34→52)
- neu: **VShell** (19)
- neu: **SalatStealer** (16)
- ↓ **Mirai** -39 (45→6)
- neu: **Rozena** (1)
- neu: **NanoCore** (1)
- neu: **RemcosRAT** (1)
- neu: **NeedleStealer** (1)
- neu: **QuasarRAT** (1)
- weg: **Moobot** (war 6)
- weg: **Gafgyt** (war 4)
- weg: **AgentTesla** (war 3)

## Änderungen – 7d-Vergleich

- ↑ **unbekannt** +5 (47→52)
- ↑ **VShell** +18 (1→19)
- ↑ **SalatStealer** +15 (1→16)
- ↓ **Mirai** -14 (20→6)
- neu: **Rozena** (1)
- neu: **NanoCore** (1)
- neu: **VIPKeylogger** (1)
- neu: **NeedleStealer** (1)
- weg: **Prometei** (war 8)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 2.464 MB |
| σ Dateigröße | 5.121 MB |
| Ø Risiko-Score | 49.6/100 |
| Ø Klassifikations-Konfidenz | 43.5% |
| Samples mit VT | 5/101 |
| Samples mit MITRE | 9/101 |
| Eindeutige Familien | 12 |
| Eindeutige Tags | 29 |
| Unbekannte Familien | 41 (40.6%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 09:35 | [d3d30074ac3b…](https://bazaar.abuse.ch/sample/d3d30074ac3b4e32fc968f3507fb4f57d72a6e8fdfc39265f893180cb1d0e1ce/) | `zip` | SalatStealer | 82.2 | – | – | 🌐MY |
| 09:34 | [710223f2d27d…](https://bazaar.abuse.ch/sample/710223f2d27d48fb2ffc640d8ea8d91b2005a54c315d46ca703cfcef1de75d40/) | `macho` | unbekannt | 32.7 | – | – | 🇺🇸US |
| 09:34 | [57e1cc9afd19…](https://bazaar.abuse.ch/sample/57e1cc9afd19fbc0d32a9680b1f3f45ed7373bef39a4254ed1316617d7e62037/) | `zip` | SalatStealer | 82.2 | – | – | 🌐MY |
| 09:34 | [eb2fea75c338…](https://bazaar.abuse.ch/sample/eb2fea75c3389d394f143a0ffcf148d77109766250ab914a8e9527fd3ae225e3/) | `sh` | unbekannt | 32.7 | – | – | 🇩🇪DE |
| 09:33 | [b1c4cb41f156…](https://bazaar.abuse.ch/sample/b1c4cb41f156c00bebd160f73f482e1f3ee43e5b9f9e2b9caf7ef3a5de102fbd/) | `zip` | SalatStealer | 82.2 | – | – | 🌐MY |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 04.12.2026 09:36 UTC*