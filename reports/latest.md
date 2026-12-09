# MalwareBazaar – 09.12.2026 03:25 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `dca3fbe174b1693ef8f5…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **100** |
| Kritisch (≥75) | **30** |
| Höchster Score | **84.4/100** – 1ef4b3eca36ce61f… |
| Häufigste Familie | **VisionBot** (33x) |
| Häufigster Typ | **elf** (80x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 5 Samples |
| MITRE gemappt | 28 Samples |
| Ø Dateigröße | 4.16 MB (σ=5.77) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 80 | 80.0%  ████████████████ |
| `exe` | 12 | 12.0%  ██ |
| `msi` | 3 | 3.0%   |
| `dll` | 2 | 2.0%   |
| `apk` | 2 | 2.0%   |
| `macho` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | VisionBot | 33 | 33.0% |
| 2 | Mirai | 27 | 27.0% |
| 3 | unbekannt | 22 | 22.0% |
| 4 | ConnectWise | 7 | 7.0% |
| 5 | Snowlight | 4 | 4.0% |
| 6 | Prometei | 3 | 3.0% |
| 7 | VShell | 2 | 2.0% |
| 8 | Obfuscated | 1 | 1.0% |
| 9 | NeedleHDRAT | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Linux-Malware | 50 | 50.0% | 45% |
| Botnet/IoT | 27 | 27.0% | 95% |
| Windows-Malware | 14 | 14.0% | 35% |
| Cryptominer | 2 | 2.0% | 75% |
| Android-Malware | 2 | 2.0% | 45% |
| Andere / Unbekannt | 1 | 1.0% | 20% |
| Loader | 1 | 1.0% | 75% |
| Trojaner | 1 | 1.0% | 65% |
| RAT | 1 | 1.0% | 75% |
| Infostealer | 1 | 1.0% | 75% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 30 | 30.0% |
| 🟠 HOCH | 4 | 4.0% |
| 🟡 MITTEL | 65 | 65.0% |
| 🟢 NIEDRIG | 1 | 1.0% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [1ef4b3eca36ce6…](https://bazaar.abuse.ch/sample/1ef4b3eca36ce61f44795851d9daaefcb8a9150f819721f56b1bf232473e9e28/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [bc3ae0c5a3b4dc…](https://bazaar.abuse.ch/sample/bc3ae0c5a3b4dc63a8e3f45ed20f01f0202281f1ebe3118ae732bc46f3ab542c/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [d2c03b4fd9fca8…](https://bazaar.abuse.ch/sample/d2c03b4fd9fca8635259b6ebf575481297b074a8e2bb791196de046d78956f73/) | Mirai | Botnet/IoT | **83.9** | 🔴 KRITISCH | – | – | ? |
| [9875db9038814c…](https://bazaar.abuse.ch/sample/9875db9038814ce2ca774f357aea75eb109be79f2d1b6cebf7a2c99602d3a495/) | Mirai | Botnet/IoT | **83.8** | 🔴 KRITISCH | – | – | ? |
| [df71d96042cb10…](https://bazaar.abuse.ch/sample/df71d96042cb10d01657c7c79d69d5036cf59b9c8aaf2c8e436c74589bfac265/) | Mirai | Botnet/IoT | **83.8** | 🔴 KRITISCH | – | – | ? |
| [b2d1f46c4c9374…](https://bazaar.abuse.ch/sample/b2d1f46c4c9374aef81d637c8732e166556383df5ae560362c73a680fd71087e/) | Mirai | Botnet/IoT | **83.6** | 🔴 KRITISCH | – | – | ? |
| [0e838168d5620b…](https://bazaar.abuse.ch/sample/0e838168d5620be0440b69b8af555d10c9797df5c08796603b79ea5218423707/) | Mirai | Botnet/IoT | **82.9** | 🔴 KRITISCH | – | – | ? |
| [dfcf2e6a4bc140…](https://bazaar.abuse.ch/sample/dfcf2e6a4bc140934916d55458686893f27ebf08a0b7ec1f0516d31f333d3a18/) | Mirai | Botnet/IoT | **82.8** | 🔴 KRITISCH | – | – | ? |
| [1fa7f6e923f33a…](https://bazaar.abuse.ch/sample/1fa7f6e923f33a5cbdeeb3e387c150cebc0cceeb83c2659cd4a84e30a01cbe79/) | Mirai | Botnet/IoT | **82.8** | 🔴 KRITISCH | – | – | ? |
| [dcf46a9dc4588d…](https://bazaar.abuse.ch/sample/dcf46a9dc4588d523eef9aee0738cc38b57da8ebdf0311a7e2a0158b0b9602e4/) | Mirai | Botnet/IoT | **82.8** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.1% Erkennungsrate (6720/8285 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.1% | 6720/8285 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.5% | 6418/8285 |
| 6 | Kaspersky | 75.3% | 6237/8284 |
| 7 | Ad-Aware | 75.0% | 3/4 |
| 8 | Google | 71.3% | 5902/8281 |
| 9 | Rising | 68.6% | 5685/8285 |
| 10 | Varist | 66.1% | 5476/8280 |
| 11 | Tencent | 65.3% | 5264/8059 |
| 12 | Avast | 64.9% | 5371/8281 |
| 13 | AVG | 64.9% | 5371/8280 |
| 14 | huorong | 61.2% | 5062/8276 |
| 15 | McAfeeD | 61.2% | 5065/8277 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 82 | 82.0% |
| 🪟 Windows | 15 | 15.0% |
| 🤖 Android | 2 | 2.0% |
| 🍎 macOS | 1 | 1.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 93 | 93.0% |
| Trojanisierte Software | 3 | 3.0% |
| MaaS-Loader | 2 | 2.0% |
| APK-Sideloading | 2 | 2.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 45 | 45.0% |
| 2 | 🇺🇸 US | 30 | 30.0% |
| 3 | 🇳🇱 NL | 15 | 15.0% |
| 4 | 🇨🇭 CH | 3 | 3.0% |
| 5 | 🇸🇬 SG | 3 | 3.0% |
| 6 | 🇫🇷 FR | 2 | 2.0% |
| 7 | 🇯🇵 JP | 2 | 2.0% |

## MITRE ATT&CK

> 28 von 100 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 28 |
| Lateral Movement | 28 |

<details><summary>1ef4b3eca36ce61f4479… – Mirai | 🔴 KRITISCH 84.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>bc3ae0c5a3b4dc63a8e3… – Mirai | 🔴 KRITISCH 84.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>d2c03b4fd9fca8635259… – Mirai | 🔴 KRITISCH 83.9/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>9875db9038814ce2ca77… – Mirai | 🔴 KRITISCH 83.8/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>df71d96042cb10d01657… – Mirai | 🔴 KRITISCH 83.8/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [ca440b57620f74be7b3e…](https://bazaar.abuse.ch/sample/ca440b57620f74be7b3eaf13735543e77b992ed8195e6a2057b18ae80b392452/)

- **Familie:** Obfuscated
- **Erkannt von:** 4 von 73 Engines (5.5%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** Linux/Packed.Obfuscated.B suspicious application
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (4/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ESET-NOD32 | `Linux/Packed.Obfuscated.B suspicious application` |
| SentinelOne | `Static AI - Suspicious ELF` |
| Tencent | `Linux.Backdoor.Agent.Jcnw` |
| alibabacloud | `VirTool:Linux/Packed.Obfuscated.B` |

### [dca3fbe174b1693ef8f5…](https://bazaar.abuse.ch/sample/dca3fbe174b1693ef8f56558e13ae06ad583fe48711a977e4c44af00fe532000/) ⭐ **WOCHEN-SAMPLE**

- **Familie:** ConnectWise
- **Erkannt von:** 14 von 73 Engines (19.2%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Tool.Convagent.Win32.869
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (14/73):**

| Engine | Erkannter Name |
|--------|----------------|
| DrWeb | `Program.RemoteAdmin.975` |
| ESET-NOD32 | `Win32/RemoteAdmin.ConnectWiseControl.Q potentially unsafe application` |
| Google | `Detected` |
| Jiangmin | `Trojan.Agent.edgo` |
| Kaspersky | `not-a-virus:HEUR:RemoteAdmin.Win32.ConnectWise.gen` |
| NANO-Antivirus | `Riskware.Win32.RemoteAdmin.ljylbz` |
| SentinelOne | `Static AI - Suspicious PE` |
| Tencent | `Hacktool.Win32.ScreenConnect.16007504` |
| VBA32 | `BScope.Riskware.ConnectWise` |
| Varist | `W32/ConnectWise.AB.gen!Eldorado` |
| VirIT | `Trojan.Win32.GenusC.IYJ` |
| Yandex | `Riskware.RemoteAdmin!O4vT/8AeK2A` |
| Zillya | `Tool.Convagent.Win32.869` |
| huorong | `HackTool/ConnectWiseControl.i` |

### [ad506ead9f6caa35eab0…](https://bazaar.abuse.ch/sample/ad506ead9f6caa35eab0cbbb100cc8042ddaa6f78789d45263f27941d4176fc2/)

- **Familie:** Mirai
- **Erkannt von:** 32 von 73 Engines (43.8%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Gen:Variant.Linux.Mirai.36
- **VT-Reputation:** 0
- **Microsoft Defender:** ✓ **JA** – `Gen:Variant.Linux.Mirai.36`

**Erkennende Engines (32/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Gen:Variant.Linux.Mirai.36` |
| AVG | `ELF:Mirai-CLP [Bot]` |
| AhnLab-V3 | `Worm/Linux.Mirai.SE286` |
| Antiy-AVL | `Trojan/Linux.Mirai` |
| Arcabit | `Trojan.Linux.Mirai.36` |
| Avast | `ELF:Mirai-CLP [Bot]` |
| Avast-Mobile | `ELF:Mirai-CLQ [Bot]` |
| Avira | `TR/LINUX.Mirai.CLP` |
| BitDefender 🛡️ | `Gen:Variant.Linux.Mirai.36` |
| CTX | `elf.unknown.mirai` |
| ClamAV | `Unix.Trojan.Mirai-10008934-0` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.Mirai.9853` |
| Emsisoft | `Gen:Variant.Linux.Mirai.36 (B)` |
| F-Secure | `Trojan.TR/LINUX.Mirai.CLP` |
| Fortinet | `ELF/Mirai.BO!tr` |
| GData | `Linux.Trojan.Gafgyt.B` |
| Google | `Detected` |
| Ikarus | `Trojan.Linux.Mirai` |
| Kaspersky | `HEUR:Backdoor.Linux.Mirai.oc` |
| Lionic | `Trojan.ELF.Mirai.4!c` |
| McAfeeD | `Trojan:Linux/GenericY.HS` |
| MicroWorld-eScan | `Gen:Variant.Linux.Mirai.36` |
| Microsoft 🛡️ | `Backdoor:Linux/Mirai.LR!MTB` |
| Rising | `Backdoor.Mirai/Linux!1.14B8A (CLASSIC)` |
| Sangfor | `Suspicious.Linux.Save.a` |
| SentinelOne | `Static AI - Malicious ELF` |
| Sophos | `Mal/Generic-S` |
| Tencent | `Backdoor.Linux.Mirai.cerra` |
| VIPRE | `Gen:Variant.Linux.Mirai.36` |
| Varist | `E32/Mirai.EN.gen!Camelot` |
| huorong | `Trojan/Linux.Mirai.na` |

### [dede81a68862a605186f…](https://bazaar.abuse.ch/sample/dede81a68862a605186f4331fddc9967beb3efb454ac97da19b4d6c092ee642b/)

- **Familie:** Mirai
- **Erkannt von:** 31 von 73 Engines (42.5%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Gen:Variant.Linux.Mirai.36
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Gen:Variant.Linux.Mirai.36`

**Erkennende Engines (31/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Gen:Variant.Linux.Mirai.36` |
| AVG | `ELF:Mirai-CLQ [Bot]` |
| AhnLab-V3 | `Worm/Linux.Mirai.SE286` |
| Antiy-AVL | `Trojan[Backdoor]/Linux.Mirai` |
| Arcabit | `Trojan.Linux.Mirai.36` |
| Avast | `ELF:Mirai-CLQ [Bot]` |
| Avast-Mobile | `ELF:Mirai-CLQ [Bot]` |
| Avira | `TR/LINUX.Mirai.CLQ` |
| BitDefender 🛡️ | `Gen:Variant.Linux.Mirai.36` |
| CTX | `elf.unknown.mirai` |
| ClamAV | `Unix.Trojan.Mirai-10008934-0` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.Mirai.9821` |
| Emsisoft | `Gen:Variant.Linux.Mirai.36 (B)` |
| F-Secure | `Trojan.TR/LINUX.Mirai.CLQ` |
| GData | `Linux.Trojan.Gafgyt.B` |
| Google | `Detected` |
| Ikarus | `Backdoor.Linux.Mirai` |
| Kaspersky | `HEUR:Backdoor.Linux.Mirai.oc` |
| Lionic | `Trojan.ELF.Mirai.4!c` |
| McAfeeD | `Trojan:Linux/GenericY.HS` |
| MicroWorld-eScan | `Gen:Variant.Linux.Mirai.36` |
| Microsoft 🛡️ | `Backdoor:Linux/Mirai.AR!MTB` |
| Rising | `Backdoor.Mirai/Linux!1.14B8A (CLASSIC)` |
| Sangfor | `Suspicious.Linux.Save.a` |
| SentinelOne | `Static AI - Malicious ELF` |
| Sophos | `Mal/Generic-S` |
| Tencent | `Backdoor.Linux.Mirai.ck` |
| VIPRE | `Gen:Variant.Linux.Mirai.36` |
| Varist | `E32/Mirai.EN.gen!Camelot` |
| huorong | `Trojan/Linux.Mirai.na` |

### [1fdb0fb2abde580c92ce…](https://bazaar.abuse.ch/sample/1fdb0fb2abde580c92ced9dbe9e4b24fd857e88bfe0aaf3f9b0135c68741da6a/)

- **Familie:** unbekannt
- **Erkannt von:** 0 von 73 Engines (0.0%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** –
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt


## Top Tags

- **elf** (80×)
- **Mirai** (26×)
- **VisionBot** (23×)
- **Torii** (22×)
- **upx-dec** (15×)
- **upx** (15×)
- **exe** (14×)
- **ConnectWise** (7×)
- **rmm-abuse** (6×)
- **ScreenConnect** (6×)
- **signed** (6×)
- **Snowlight** (4×)
- **honeypot** (4×)
- **msi** (3×)
- **diicot** (3×)

## Änderungen – 24h-Vergleich

- neu: **VisionBot** (33)
- ↑ **Mirai** +21 (6→27)
- ↓ **unbekannt** -38 (60→22)
- ↑ **ConnectWise** +3 (4→7)
- ↓ **Snowlight** -1 (5→4)
- ↑ **Prometei** +1 (2→3)
- neu: **VShell** (2)
- neu: **Obfuscated** (1)
- neu: **NeedleHDRAT** (1)
- weg: **DDoSAgent** (war 2)
- weg: **njrat** (war 2)
- weg: **FunStealer** (war 6)
- weg: **AgentTesla** (war 2)

## Änderungen – 7d-Vergleich

- neu: **VisionBot** (33)
- ↑ **Mirai** +14 (13→27)
- ↓ **unbekannt** -34 (56→22)
- ↑ **ConnectWise** +6 (1→7)
- ↑ **Snowlight** +1 (3→4)
- ↓ **VShell** -5 (7→2)
- neu: **Obfuscated** (1)
- neu: **NeedleHDRAT** (1)
- weg: **njrat** (war 2)
- weg: **SalatStealer** (war 2)
- weg: **CoinMiner** (war 2)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 4.165 MB |
| σ Dateigröße | 5.766 MB |
| Ø Risiko-Score | 54.3/100 |
| Ø Klassifikations-Konfidenz | 58.6% |
| Samples mit VT | 5/100 |
| Samples mit MITRE | 28/100 |
| Eindeutige Familien | 9 |
| Eindeutige Tags | 34 |
| Unbekannte Familien | 1 (1.0%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 03:13 | [1ef4b3eca36c…](https://bazaar.abuse.ch/sample/1ef4b3eca36ce61f44795851d9daaefcb8a9150f819721f56b1bf232473e9e28/) | `elf` | Mirai | 84.4 | – | – | 🇳🇱NL |
| 03:13 | [bc3ae0c5a3b4…](https://bazaar.abuse.ch/sample/bc3ae0c5a3b4dc63a8e3f45ed20f01f0202281f1ebe3118ae732bc46f3ab542c/) | `elf` | Mirai | 84.4 | – | – | 🇩🇪DE |
| 02:47 | [338f7f5ba0d4…](https://bazaar.abuse.ch/sample/338f7f5ba0d4e0596b67ffa96220aee8a8ab536683fbb599a22b80aa0958cf4b/) | `elf` | Snowlight | 42.8 | – | – | 🇺🇸US |
| 02:47 | [c2fb8fae1205…](https://bazaar.abuse.ch/sample/c2fb8fae12057a32b277bf8c25d9842f0c24e7a9fe42f16130cf699ec7d3ce92/) | `elf` | Snowlight | 42.8 | – | – | 🇺🇸US |
| 02:46 | [d648f16d1c12…](https://bazaar.abuse.ch/sample/d648f16d1c12f173c9defc5fb588a114ea8cbc724ba0bc2fe6eede363aa01c37/) | `exe` | ConnectWise | 38.5 | – | – | 🇺🇸US |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 09.12.2026 03:25 UTC*