# MalwareBazaar – 11.12.2026 01:15 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `dca3fbe174b1693ef8f5…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **71** |
| Höchster Score | **89.0/100** – d6ad9bb4182a0c7c… |
| Häufigste Familie | **Mirai** (49x) |
| Häufigster Typ | **elf** (61x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 3 Samples |
| MITRE gemappt | 69 Samples |
| Ø Dateigröße | 1.27 MB (σ=6.03) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 61 | 60.4%  ████████████ |
| `rar` | 12 | 11.9%  ██ |
| `exe` | 8 | 7.9%  █ |
| `zip` | 8 | 7.9%  █ |
| `js` | 4 | 4.0%   |
| `sh` | 3 | 3.0%   |
| `bat` | 2 | 2.0%   |
| `apk` | 1 | 1.0%   |
| `cmd` | 1 | 1.0%   |
| `tar` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | Mirai | 49 | 48.5% |
| 2 | unbekannt | 22 | 21.8% |
| 3 | RemcosRAT | 13 | 12.9% |
| 4 | Prometei | 6 | 5.9% |
| 5 | AsyncRAT | 2 | 2.0% |
| 6 | Formbook | 2 | 2.0% |
| 7 | GuLoader | 2 | 2.0% |
| 8 | RustyStealer | 1 | 1.0% |
| 9 | njrat | 1 | 1.0% |
| 10 | RemusStealer | 1 | 1.0% |
| 11 | CoinMiner | 1 | 1.0% |
| 12 | ConnectWise | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Botnet/IoT | 51 | 50.5% | 94% |
| RAT | 16 | 15.8% | 95% |
| Linux-Malware | 11 | 10.9% | 45% |
| Andere / Unbekannt | 9 | 8.9% | 20% |
| Infostealer | 4 | 4.0% | 85% |
| Loader | 3 | 3.0% | 88% |
| Skript/Dropper | 3 | 3.0% | 35% |
| Trojaner | 2 | 2.0% | 65% |
| Android-Malware | 1 | 1.0% | 45% |
| Windows-Malware | 1 | 1.0% | 35% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 71 | 70.3% |
| 🟠 HOCH | 5 | 5.0% |
| 🟡 MITTEL | 16 | 15.8% |
| 🟢 NIEDRIG | 9 | 8.9% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [d6ad9bb4182a0c…](https://bazaar.abuse.ch/sample/d6ad9bb4182a0c7c7a5ef75b41c04235fa3d57774af975f6085ea3adb2d1acbb/) | AsyncRAT | RAT | **89.0** | 🔴 KRITISCH | – | – | ? |
| [9919b152361283…](https://bazaar.abuse.ch/sample/9919b152361283ef20e19acdb17b7fa2831c89cecb8f0b38607dda84fcc72073/) | njrat | RAT | **89.0** | 🔴 KRITISCH | – | – | ? |
| [09bdf083895fd9…](https://bazaar.abuse.ch/sample/09bdf083895fd9a19c26f80c9d01fe1e58b2ec6dc2e0406df8851857d204fe66/) | Formbook | Infostealer | **88.8** | 🔴 KRITISCH | – | – | ? |
| [81de7bdf3bc5bc…](https://bazaar.abuse.ch/sample/81de7bdf3bc5bcdabe53f6f25cc7d27ee472f58fbc5ffd86180ec55c87eda03b/) | Formbook | Infostealer | **88.8** | 🔴 KRITISCH | – | – | ? |
| [ffd6b4966e8deb…](https://bazaar.abuse.ch/sample/ffd6b4966e8deb42c7c92892a57b1ec57cb784433bd3a93ac44ae9bbac528584/) | AsyncRAT | RAT | **88.7** | 🔴 KRITISCH | – | – | ? |
| [f85fb9dea6d4f8…](https://bazaar.abuse.ch/sample/f85fb9dea6d4f874f04d4664b3a6a83ab8fa25ba68047b93dc83b9cf4678b91f/) | RemcosRAT | RAT | **88.0** | 🔴 KRITISCH | – | – | ? |
| [710ae09cd8bbe9…](https://bazaar.abuse.ch/sample/710ae09cd8bbe932bca6a9bb71bd4a3be0c96efbc75f7bebcee24a9194c5871a/) | RemcosRAT | RAT | **88.0** | 🔴 KRITISCH | – | – | ? |
| [f5f2bc4748ba4a…](https://bazaar.abuse.ch/sample/f5f2bc4748ba4a7bcd5db963fe87847fb1963b18042de5f7a1780879cdaccf9f/) | RemcosRAT | RAT | **88.0** | 🔴 KRITISCH | – | – | ? |
| [db419e3e09fe10…](https://bazaar.abuse.ch/sample/db419e3e09fe10ec1e57593c15fc9b8d2573b036cf70cde0892abdfac2fbef7c/) | RemcosRAT | RAT | **88.0** | 🔴 KRITISCH | – | – | ? |
| [1cfc4790d3a116…](https://bazaar.abuse.ch/sample/1cfc4790d3a11663c12e153c334f7e90ad50d17a0817bd05db86f5aae6d127e5/) | RemcosRAT | RAT | **88.0** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.1% Erkennungsrate (6728/8296 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.1% | 6728/8296 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.5% | 6428/8296 |
| 6 | Kaspersky | 75.3% | 6248/8295 |
| 7 | Ad-Aware | 75.0% | 3/4 |
| 8 | Tamiza | 71.4% | 5/7 |
| 9 | Google | 71.3% | 5910/8292 |
| 10 | Rising | 68.6% | 5693/8296 |
| 11 | Varist | 66.1% | 5484/8291 |
| 12 | Tencent | 65.3% | 5272/8070 |
| 13 | Avast | 64.9% | 5378/8292 |
| 14 | AVG | 64.9% | 5378/8291 |
| 15 | huorong | 61.2% | 5072/8287 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 64 | 63.4% |
| 📦 Archiv | 20 | 19.8% |
| 🪟 Windows | 10 | 9.9% |
| ❓ Unbekannt | 6 | 5.9% |
| 🤖 Android | 1 | 1.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 93 | 92.1% |
| Drive-By / Exploit-Kit | 6 | 5.9% |
| APK-Sideloading | 1 | 1.0% |
| C2 / Nachladen | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 61 | 60.4% |
| 2 | 🇨🇭 CH | 28 | 27.7% |
| 3 | 🇺🇸 US | 8 | 7.9% |
| 4 | 🇨🇦 CA | 1 | 1.0% |
| 5 | 🇯🇵 JP | 1 | 1.0% |
| 6 | 🇸🇬 SG | 1 | 1.0% |
| 7 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 69 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 49 |
| Lateral Movement | 49 |
| Command and Control | 16 |
| Collection | 16 |
| Execution | 5 |
| Credential Access | 2 |
| Defense Evasion | 2 |

<details><summary>d6ad9bb4182a0c7c7a5e… – AsyncRAT | 🔴 KRITISCH 89.0/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Execution | [T1059](https://attack.mitre.org/techniques/T1059/) | Command and Scripting Interpreter |

</details>
<details><summary>9919b152361283ef20e1… – njrat | 🔴 KRITISCH 89.0/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Execution | [T1059](https://attack.mitre.org/techniques/T1059/) | Command and Scripting Interpreter |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>09bdf083895fd9a19c26… – Formbook | 🔴 KRITISCH 88.8/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Credential Access | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |
| Collection | [T1005](https://attack.mitre.org/techniques/T1005/) | Data from Local System |

</details>
<details><summary>81de7bdf3bc5bcdabe53… – Formbook | 🔴 KRITISCH 88.8/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Credential Access | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |
| Collection | [T1005](https://attack.mitre.org/techniques/T1005/) | Data from Local System |

</details>
<details><summary>ffd6b4966e8deb42c7c9… – AsyncRAT | 🔴 KRITISCH 88.7/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Execution | [T1059](https://attack.mitre.org/techniques/T1059/) | Command and Scripting Interpreter |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [54bc25e056b7ddc35207…](https://bazaar.abuse.ch/sample/54bc25e056b7ddc35207874e5e2a1ba54bf498429b79138afb6eb968dcc2d734/)

- **Familie:** Prometei
- **Erkannt von:** 32 von 73 Engines (43.8%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Trojan.Linux.Prometei.118
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Trojan.Linux.Prometei.118`

**Erkennende Engines (32/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Trojan.Linux.Prometei.118` |
| AVG | `ELF:Prometei-D [Trj]` |
| Antiy-AVL | `Trojan[Backdoor]/Linux.Prometei` |
| Arcabit | `Trojan.Linux.Prometei.118` |
| Avast | `ELF:Prometei-D [Trj]` |
| Avast-Mobile | `ELF:Prometei-B [Trj]` |
| Avira | `TR/LINUX.Prometei.D` |
| BitDefender 🛡️ | `Trojan.Linux.Prometei.118` |
| CTX | `elf.trojan.prometei` |
| ClamAV | `Unix.Trojan.Prometei-10045459-0` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.BackDoor.Prometei.12` |
| ESET-NOD32 | `Linux/Prometei.B trojan` |
| Elastic | `Linux.Hacktool.Flooder` |
| Emsisoft | `Trojan.Linux.Prometei.118 (B)` |
| F-Secure | `Trojan.TR/LINUX.Prometei.D` |
| Fortinet | `Linux/Prometei.B!tr` |
| GData | `Trojan.Linux.Prometei.118` |
| Google | `Detected` |
| Ikarus | `Trojan.Linux.Prometei` |
| Kaspersky | `HEUR:Backdoor.Linux.Prometei.a` |
| McAfeeD | `Trojan:Win/Prometei.P` |
| MicroWorld-eScan | `Trojan.Linux.Prometei.118` |
| Microsoft 🛡️ | `Trojan:Linux/CoinMiner.MK!MTB` |
| Rising | `Backdoor.Prometei/Linux!1.DBE7 (CLASSIC)` |
| SentinelOne | `Static AI - Malicious ELF` |
| Skyhigh | `Prometei!273679DAA7B9` |
| Tamiza | `Backdoor:Linux/CoinMiner.T1` |
| Tencent | `Backdoor.Linux.Prometei.c` |
| VIPRE | `Trojan.Linux.Prometei.118` |
| Varist | `E64/PrometeiS.C` |
| huorong | `Trojan/Prometei.c` |

### [c4951903f2f05d62a0a4…](https://bazaar.abuse.ch/sample/c4951903f2f05d62a0a450cade2116743829ffdba41b60fe7fd12afc09a4d0d2/)

- **Familie:** CoinMiner
- **Erkannt von:** 52 von 73 Engines (71.2%)
- **Erkennungsqualität:** ✅ GUT ERKANNT
- **Häufigster Name:** Gen:Variant.Worm.Phorpiex.10
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Gen:Variant.Worm.Phorpiex.10`

**Erkennende Engines (52/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Gen:Variant.Worm.Phorpiex.10` |
| APEX | `Malicious` |
| AVG | `Win32:KadrBot [Trj]` |
| AhnLab-V3 | `Trojan/Win.Generic.C4630408` |
| Antiy-AVL | `Trojan[Banker]/Win32.Phorpiex` |
| Arcabit | `Trojan.Worm.Phorpiex.10` |
| Avast | `Win32:KadrBot [Trj]` |
| Avira | `TR/W32.KadrBot` |
| BitDefender 🛡️ | `Gen:Variant.Worm.Phorpiex.10` |
| CTX | `exe.worm.phorpiex` |
| CrowdStrike | `win/malicious_confidence_100% (W)` |
| Cylance | `Unsafe` |
| Cynet | `Malicious (score: 100)` |
| DeepInstinct | `MALICIOUS` |
| DrWeb | `Win32.HLLW.Phorpiex.1704` |
| ESET-NOD32 | `Win32/Phorpiex.AS worm` |
| Elastic | `malicious (high confidence)` |
| Emsisoft | `Gen:Variant.Worm.Phorpiex.10 (B)` |
| F-Secure | `Trojan.TR/W32.KadrBot` |
| GData | `Win32.Trojan.Phorphiex.A` |
| Google | `Detected` |
| Ikarus | `Trojan.Win32.Phorpiex` |
| Kaspersky | `HEUR:Trojan-Banker.Win32.Phorpiex.gen` |
| Kingsoft | `Win32.Trojan-Banker.Phorpiex.gen` |
| Lionic | `Trojan.Win32.KadrBot.7!c` |
| Malwarebytes | `Phorpiex.Trojan.Bot.DDS` |
| MaxSecure | `Trojan.Malware.300983.susgen` |
| McAfeeD | `Real Protect-LS!BC997AB05EA6` |
| MicroWorld-eScan | `Gen:Variant.Worm.Phorpiex.10` |
| Microsoft 🛡️ | `Trojan:Win32/Phorpiex.RC!MTB` |
| NANO-Antivirus | `Trojan.Win32.Phorpiex.lkikwj` |
| Paloalto | `generic.ml` |
| Panda | `Adware/SecurityProtection` |
| Rising | `Worm.Phorpiex!1.1070A (CLASSIC)` |
| SUPERAntiSpyware | `Trojan.Agent/Gen-DownloaderPhorpiex` |
| Sangfor | `Trojan.Win32.Save.a` |
| SentinelOne | `Static AI - Malicious PE` |
| Skyhigh | `BehavesLike.Win32.Dropper.mh` |
| Sophos | `Mal/Generic-S` |
| Symantec | `ML.Attribute.HighConfidence` |
| Tamiza | `Stealer:Win32/ClipperWalletSwap.A` |
| Tencent | `Worm.Win32.Phorpiex.16008460` |
| Trapmine | `malicious.high.ml.score` |
| TrellixENS | `Trojan-JBKQ!BC997AB05EA6` |
| TrendMicro-HouseCall | `Trojan.Win32.VSX.PE04CAR` |
| VBA32 | `BScope.Worm.Propriex` |
| VIPRE | `Gen:Variant.Worm.Phorpiex.10` |
| Varist | `W32/Phorpiex.AU.gen!Eldorado` |
| VirIT | `Trojan.Win32.GenusC.KGO` |
| Webroot | `W32.Trojan.Gen` |
| alibabacloud | `Trojan[stealer]:Win/Phorpiex.AB` |
| huorong | `Worm/Phorpiex.x` |

### [dca3fbe174b1693ef8f5…](https://bazaar.abuse.ch/sample/dca3fbe174b1693ef8f56558e13ae06ad583fe48711a977e4c44af00fe532000/) ⭐ **WOCHEN-SAMPLE**

- **Familie:** ConnectWise
- **Erkannt von:** 20 von 73 Engines (27.4%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Riskware.Win32.ConnectWise.1!c
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (20/73):**

| Engine | Erkannter Name |
|--------|----------------|
| Cylance | `Unsafe` |
| DeepInstinct | `MALICIOUS` |
| DrWeb | `Program.RemoteAdmin.975` |
| ESET-NOD32 | `Win32/RemoteAdmin.ConnectWiseControl.Q potentially unsafe application` |
| Google | `Detected` |
| Jiangmin | `Trojan.Agent.edgo` |
| Kaspersky | `not-a-virus:HEUR:RemoteAdmin.Win32.ConnectWise.gen` |
| Kingsoft | `Win32.HACKTOOL.RemoteAdmin.v` |
| Lionic | `Riskware.Win32.ConnectWise.1!c` |
| Microsoft 🛡️ | `Trojan:Win32/Qwexlafiba!rfn` |
| NANO-Antivirus | `Riskware.Win32.RemoteAdmin.ljylbz` |
| Rising | `Hacktool.ConnectWiseControl!8.17790 (CLOUD)` |
| SentinelOne | `Static AI - Suspicious PE` |
| Tencent | `Hacktool.Win32.ScreenConnect.16007504` |
| VBA32 | `BScope.Riskware.ConnectWise` |
| Varist | `W32/ConnectWise.AB.gen!Eldorado` |
| VirIT | `Trojan.Win32.GenusC.IYJ` |
| Yandex | `Riskware.RemoteAdmin!O4vT/8AeK2A` |
| Zillya | `Tool.Convagent.Win32.869` |
| huorong | `HackTool/ConnectWiseControl.i` |


## Top Tags

- **elf** (60×)
- **Mirai** (49×)
- **Torii** (49×)
- **RemcosRAT** (13×)
- **rar** (12×)
- **zip** (8×)
- **exe** (7×)
- **Prometei** (6×)
- **js** (4×)
- **sh** (3×)
- **asyncrat** (2×)
- **ddos** (2×)
- **bat** (2×)
- **Formbook** (2×)
- **GuLoader** (2×)

## Änderungen – 24h-Vergleich

- ↑ **Mirai** +34 (15→49)
- ↓ **unbekannt** -18 (40→22)
- ↑ **RemcosRAT** +12 (1→13)
- ↓ **Prometei** -3 (9→6)
- neu: **AsyncRAT** (2)
- ↑ **Formbook** +1 (1→2)
- neu: **GuLoader** (2)
- neu: **RustyStealer** (1)
- neu: **njrat** (1)
- neu: **RemusStealer** (1)
- weg: **VisionBot** (war 26)
- weg: **AgentTesla** (war 3)
- weg: **Snowlight** (war 2)

## Änderungen – 7d-Vergleich

- ↑ **Mirai** +35 (14→49)
- ↓ **unbekannt** -27 (49→22)
- neu: **RemcosRAT** (13)
- ↑ **Prometei** +2 (4→6)
- neu: **AsyncRAT** (2)
- neu: **Formbook** (2)
- neu: **GuLoader** (2)
- neu: **RustyStealer** (1)
- ↓ **njrat** -1 (2→1)
- neu: **RemusStealer** (1)
- weg: **VShell** (war 7)
- weg: **SalatStealer** (war 2)
- weg: **Snowlight** (war 3)
- weg: **VisionBot** (war 5)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 1.266 MB |
| σ Dateigröße | 6.025 MB |
| Ø Risiko-Score | 72.6/100 |
| Ø Klassifikations-Konfidenz | 78.4% |
| Samples mit VT | 3/101 |
| Samples mit MITRE | 69/101 |
| Eindeutige Familien | 12 |
| Eindeutige Tags | 29 |
| Unbekannte Familien | 9 (8.9%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 01:14 | [3cf3492d89f3…](https://bazaar.abuse.ch/sample/3cf3492d89f356365dde084a2e176021d0bc85cd3003a8f7db416fce2a753c53/) | `elf` | unbekannt | 43.4 | – | – | 🇩🇪DE |
| 01:12 | [87b89539fb58…](https://bazaar.abuse.ch/sample/87b89539fb58e88fa66feeafe9f14302eb59534c4e4542b2ca3018fdff085988/) | `elf` | unbekannt | 43.3 | – | – | 🇩🇪DE |
| 01:11 | [41dd2661df66…](https://bazaar.abuse.ch/sample/41dd2661df661c34b963a69b4d3fdecc97aa85f0aab140ac2f8ea19e0f0c0e4b/) | `elf` | unbekannt | 43.3 | – | – | 🇩🇪DE |
| 01:11 | [739a1fb55af8…](https://bazaar.abuse.ch/sample/739a1fb55af8ed1a5595787d724247f06b50708a6e8b4d55ac89619f98787921/) | `elf` | Prometei | 43.3 | – | – | 🇩🇪DE |
| 01:08 | [0235a6f50688…](https://bazaar.abuse.ch/sample/0235a6f50688c971d62917b8017607f4d2e02485a670a2e7b389b2ee61301109/) | `elf` | Mirai | 84.5 | – | – | 🇩🇪DE |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 11.12.2026 01:15 UTC*