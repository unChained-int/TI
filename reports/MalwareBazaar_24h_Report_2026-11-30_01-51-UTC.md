# MalwareBazaar – 30.11.2026 01:51 UTC

Dieser Run hat **82 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `c7937a0589cfc76c51ef…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **83** |
| Kritisch (≥75) | **22** |
| Höchster Score | **88.8/100** – 18c32495b468b535… |
| Häufigste Familie | **unbekannt** (41x) |
| Häufigster Typ | **exe** (28x) |
| Hauptplattform | **Windows** |
| VT-angereichert | 5 Samples |
| MITRE gemappt | 16 Samples |
| Ø Dateigröße | 11.09 MB (σ=23.98) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `exe` | 28 | 33.7%  ██████ |
| `elf` | 24 | 28.9%  █████ |
| `macho` | 7 | 8.4%  █ |
| `sh` | 7 | 8.4%  █ |
| `zip` | 5 | 6.0%  █ |
| `vbs` | 4 | 4.8%   |
| `apk` | 2 | 2.4%   |
| `dll` | 2 | 2.4%   |
| `js` | 1 | 1.2%   |
| `rar` | 1 | 1.2%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 41 | 49.4% |
| 2 | Prometei | 11 | 13.3% |
| 3 | Mirai | 8 | 9.6% |
| 4 | njrat | 3 | 3.6% |
| 5 | AMOS | 3 | 3.6% |
| 6 | RemcosRAT | 2 | 2.4% |
| 7 | AgentTesla | 2 | 2.4% |
| 8 | Quakbot | 2 | 2.4% |
| 9 | RustyStealer | 2 | 2.4% |
| 10 | DarkCoreRAT | 2 | 2.4% |
| 11 | B!ml | 1 | 1.2% |
| 12 | Vidar | 1 | 1.2% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Linux-Malware | 14 | 16.9% | 45% |
| Andere / Unbekannt | 13 | 15.7% | 20% |
| Loader | 11 | 13.3% | 75% |
| Windows-Malware | 11 | 13.3% | 35% |
| RAT | 8 | 9.6% | 90% |
| Botnet/IoT | 8 | 9.6% | 95% |
| Infostealer | 5 | 6.0% | 91% |
| Trojaner | 4 | 4.8% | 65% |
| Cryptominer | 4 | 4.8% | 75% |
| Android-Malware | 2 | 2.4% | 45% |
| Skript/Dropper | 2 | 2.4% | 35% |
| Backdoor | 1 | 1.2% | 75% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 22 | 26.5% |
| 🟠 HOCH | 19 | 22.9% |
| 🟡 MITTEL | 24 | 28.9% |
| 🟢 NIEDRIG | 18 | 21.7% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [18c32495b468b5…](https://bazaar.abuse.ch/sample/18c32495b468b535514e3758e3970461fb2ccbe61a43519284ea0fc66cd0d63e/) | Vidar | Infostealer | **88.8** | 🔴 KRITISCH | – | – | ? |
| [f2e9d4e9ed248c…](https://bazaar.abuse.ch/sample/f2e9d4e9ed248c5633337e0f5fe7360735b4110c217090a15b1b0682f50f7faf/) | RemcosRAT | RAT | **87.8** | 🔴 KRITISCH | – | – | ? |
| [b196b4cea9922d…](https://bazaar.abuse.ch/sample/b196b4cea9922d605f9cc2e2094bb6a48b43f4ebfa0cbfa33e04a77778cf4443/) | njrat | RAT | **86.4** | 🔴 KRITISCH | – | – | ? |
| [f7459051b0471b…](https://bazaar.abuse.ch/sample/f7459051b0471b8b55d9f42fd43eb71809b3d3fc8894bde424785cd577a697d5/) | njrat | RAT | **86.4** | 🔴 KRITISCH | – | – | ? |
| [3ae6e2a14a5566…](https://bazaar.abuse.ch/sample/3ae6e2a14a5566a12e2c6d55b1af8277dd3d02f239239cabb4ec5f82b95e2929/) | njrat | RAT | **86.4** | 🔴 KRITISCH | – | – | ? |
| [17d97a94b51edc…](https://bazaar.abuse.ch/sample/17d97a94b51edc99bb6583da74d3085be1ad2dd987715f81e01f91181c256062/) | RemcosRAT | RAT | **86.2** | 🔴 KRITISCH | – | – | ? |
| [bd853a26439446…](https://bazaar.abuse.ch/sample/bd853a26439446f16c7d467dd910104825dc35e9605c298375b34b238f33c795/) | AMOS | Infostealer | **86.1** | 🔴 KRITISCH | – | – | ? |
| [a63dad7ca8fda3…](https://bazaar.abuse.ch/sample/a63dad7ca8fda3d1dc7ce72f61af746f1bdebb86d8b1005644e36ab95652a62e/) | AMOS | Infostealer | **86.0** | 🔴 KRITISCH | – | – | ? |
| [292382ba02c794…](https://bazaar.abuse.ch/sample/292382ba02c7943b3bfa696baa464cd84a751d7b1dd446a6736595bb6ee9fa25/) | AMOS | Infostealer | **86.0** | 🔴 KRITISCH | – | – | ? |
| [dba0606bc7d44c…](https://bazaar.abuse.ch/sample/dba0606bc7d44cdd1cedfc73d43977c0a6bf789627a496bf1404e33e9cb9749f/) | AsyncRAT | RAT | **85.4** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.2% Erkennungsrate (6659/8198 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.0% | 23/25 |
| 2 | Microsoft 🛡️ | 81.2% | 6659/8198 |
| 3 | McAfee-GW-Edition | 80.0% | 4/5 |
| 4 | MAX | 80.0% | 8/10 |
| 5 | ESET-NOD32 | 77.5% | 6356/8198 |
| 6 | Kaspersky | 75.4% | 6184/8197 |
| 7 | Ad-Aware | 75.0% | 3/4 |
| 8 | Google | 71.3% | 5843/8194 |
| 9 | Rising | 68.7% | 5632/8198 |
| 10 | Varist | 66.2% | 5421/8193 |
| 11 | Tencent | 65.3% | 5209/7972 |
| 12 | Avast | 65.1% | 5334/8194 |
| 13 | AVG | 65.1% | 5334/8193 |
| 14 | McAfeeD | 61.3% | 5019/8190 |
| 15 | huorong | 61.1% | 5005/8190 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🪟 Windows | 33 | 39.8% |
| 🐧 Linux | 32 | 38.6% |
| 🍎 macOS | 7 | 8.4% |
| 📦 Archiv | 5 | 6.0% |
| 🤖 Android | 2 | 2.4% |
| ❓ Unbekannt | 2 | 2.4% |
| 📄 Dokument | 2 | 2.4% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 65 | 78.3% |
| Trojanisierte Software | 8 | 9.6% |
| MaaS-Loader | 3 | 3.6% |
| APK-Sideloading | 2 | 2.4% |
| Drive-By / Exploit-Kit | 2 | 2.4% |
| Phishing / E-Mail-Anhang | 2 | 2.4% |
| C2 / Nachladen | 1 | 1.2% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇺🇸 US | 23 | 27.7% |
| 2 | 🇩🇪 DE | 22 | 26.5% |
| 3 | 🇸🇪 SE | 6 | 7.2% |
| 4 | 🌐 LT | 6 | 7.2% |
| 5 | 🇨🇭 CH | 5 | 6.0% |
| 6 | 🇫🇷 FR | 5 | 6.0% |
| 7 | 🇳🇱 NL | 5 | 6.0% |
| 8 | 🌐 FI | 4 | 4.8% |
| 9 | 🇧🇷 BR | 3 | 3.6% |
| 10 | 🇯🇵 JP | 2 | 2.4% |
| 11 | 🇸🇬 SG | 1 | 1.2% |
| 12 | 🌐 Unbekannt | 1 | 1.2% |

## MITRE ATT&CK

> 16 von 83 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 8 |
| Lateral Movement | 8 |
| Command and Control | 6 |
| Collection | 6 |
| Credential Access | 1 |
| Exfiltration | 1 |
| Impact | 1 |
| Execution | 1 |

<details><summary>18c32495b468b535514e… – Vidar | 🔴 KRITISCH 88.8/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Credential Access | [T1555](https://attack.mitre.org/techniques/T1555/) | Credentials from Password Stores |
| Collection | [T1005](https://attack.mitre.org/techniques/T1005/) | Data from Local System |
| Exfiltration | [T1041](https://attack.mitre.org/techniques/T1041/) | Exfiltration Over C2 Channel |

</details>
<details><summary>f2e9d4e9ed248c563333… – RemcosRAT | 🔴 KRITISCH 87.8/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>b196b4cea9922d605f9c… – njrat | 🔴 KRITISCH 86.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>f7459051b0471b8b55d9… – njrat | 🔴 KRITISCH 86.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>3ae6e2a14a5566a12e2c… – njrat | 🔴 KRITISCH 86.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [e798ac1241a06184df14…](https://bazaar.abuse.ch/sample/e798ac1241a06184df143b3a164fcc58969c8f782d2b93a5d3f2acd2c08b38f5/)

- **Familie:** B!ml
- **Erkannt von:** 1 von 72 Engines (1.4%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** Trojan:Script/Wacatac.B!ml
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (1/72):**

| Engine | Erkannter Name |
|--------|----------------|
| Microsoft 🛡️ | `Trojan:Script/Wacatac.B!ml` |

### [25f18d7e54753efd9fdf…](https://bazaar.abuse.ch/sample/25f18d7e54753efd9fdf710f98455663c7810186b71eee70eb108ed7e4ef6369/)

- **Familie:** Prometei
- **Erkannt von:** 31 von 72 Engines (43.1%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Trojan.Linux.Prometei.118
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Trojan.Linux.Prometei.118`

**Erkennende Engines (31/72):**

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
| Microsoft 🛡️ | `Trojan:Linux/Coinminer.B` |
| Rising | `Backdoor.Prometei/Linux!1.DBE7 (CLASSIC)` |
| SentinelOne | `Static AI - Malicious ELF` |
| Skyhigh | `Prometei!C84E79893B27` |
| Tencent | `Backdoor.Linux.Prometei.c` |
| VIPRE | `Trojan.Linux.Prometei.118` |
| Varist | `E64/PrometeiS.C` |
| huorong | `Trojan/Prometei.c` |

### [314341302970d7dcee1b…](https://bazaar.abuse.ch/sample/314341302970d7dcee1bf1d063befa5415217cb0da54a78ecca248e9909fab9d/)

- **Familie:** Mirai
- **Erkannt von:** 43 von 72 Engines (59.7%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Trojan.Linux.Mirai.1
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Trojan.Linux.Mirai.1`

**Erkennende Engines (43/72):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Trojan.Linux.Mirai.1` |
| AVG | `ELF:Mirai-ADP [Trj]` |
| AhnLab-V3 | `Linux/Mirai.Gen18` |
| Antiy-AVL | `Trojan[Backdoor]/Linux.Mirai` |
| Arcabit | `Trojan.Linux.Mirai.1` |
| Avast | `ELF:Mirai-ADP [Trj]` |
| Avast-Mobile | `ELF:Mirai-XW [Trj]` |
| Avira | `TR/LINUX.Mirai.ADP` |
| BitDefender 🛡️ | `Trojan.Linux.Mirai.1` |
| CTX | `elf.trojan.mirai` |
| ClamAV | `Unix.Dropper.Mirai-7135870-0` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.Mirai.10589` |
| ESET-NOD32 | `Linux/Mirai.OX trojan` |
| Emsisoft | `Trojan.Linux.Mirai.1 (B)` |
| F-Secure | `Trojan.TR/LINUX.Mirai.ADP` |
| Fortinet | `ELF/Mirai.AEO!tr` |
| GData | `Linux.Trojan.Mirai.G` |
| Google | `Detected` |
| Ikarus | `Linux.AVI.Bot` |
| Jiangmin | `Backdoor.Linux.cvtq` |
| Kaspersky | `HEUR:Backdoor.Linux.Mirai.b` |
| Kingsoft | `Linux.Backdoor.Mirai.b` |
| Lionic | `Trojan.Linux.Mirai.K!c` |
| MaxSecure | `Backdoor.WIN32.120721.A.linux.Mirai.b.YR` |
| McAfeeD | `ti!314341302970` |
| MicroWorld-eScan | `Trojan.Linux.Mirai.1` |
| Microsoft 🛡️ | `Backdoor:Linux/Mirai.EX!MTB` |
| Rising | `Backdoor.Mirai/Linux!1.12DA5 (CLASSIC)` |
| Sangfor | `Backdoor.Linux.Mirai.Vu83` |
| Skyhigh | `Linux/Mirai-FQVY!D0637E81D70A` |
| Sophos | `Linux/DDoS-CI` |
| Symantec | `Linux.Mirai` |
| Tencent | `Backdoor.Linux.Mirai.wav` |
| TrellixENS | `Linux/Mirai-FQVY!D0637E81D70A` |
| TrendMicro | `Backdoor.Linux.MIRAI.SMLBO20` |
| TrendMicro-HouseCall | `Backdoor.Linux.MIRAI.SMLBO20` |
| VIPRE | `Trojan.Linux.Mirai.1` |
| Varist | `E32/Mirai.X.gen!Camelot` |
| VirIT | `Linux.Mirai.CDM` |
| ZoneAlarm | `Linux/DDoS-CI` |
| alibabacloud | `DDoS:Linux/Mirai.OD` |
| huorong | `Trojan/Linux.Mirai.g` |

### [857ac5bbbc2952eb38a1…](https://bazaar.abuse.ch/sample/857ac5bbbc2952eb38a19faf53a00e9d604a15886067451e3e99cb1885bd0fbb/)

- **Familie:** Application.Generic.37095009
- **Erkannt von:** 25 von 72 Engines (34.7%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Application.Generic.37095009
- **VT-Reputation:** 0
- **Microsoft Defender:** ✓ **JA** – `Trojan:Linux/CoinMiner!rfn`

**Erkennende Engines (25/72):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Application.Generic.37095009` |
| Arcabit | `Application.Generic.D2360661` |
| Avast-Mobile | `FileRepMalware [Trj]` |
| Avira | `TR/LINUX.Downloade.CW` |
| CTX | `elf.unknown.generic` |
| Cynet | `Malicious (score: 99)` |
| ESET-NOD32 | `Linux/CoinMiner.AOI trojan` |
| Emsisoft | `Application.Generic.37095009 (B)` |
| F-Secure | `Trojan.TR/LINUX.Downloade.CW` |
| Fortinet | `Adware/Miner` |
| GData | `Application.Generic.37095009` |
| Ikarus | `Trojan.Linux.Coinminer` |
| Lionic | `Trojan.Linux.Generic.4!c` |
| MaxSecure | `Trojan.Malware.8328611.susgen.npe` |
| McAfeeD | `ti!857AC5BBBC29` |
| MicroWorld-eScan | `Application.Generic.37095009` |
| Microsoft 🛡️ | `Trojan:Linux/CoinMiner!rfn` |
| Rising | `Trojan.CoinMiner/Linux!8.132F9 (TFE:1B:GjsVJSkICaD)` |
| SentinelOne | `Static AI - Suspicious ELF` |
| Symantec | `Trojan.Miner!ATN` |
| Tencent | `Malware.Linux.Generic.1c0c733d` |
| TrendMicro-HouseCall | `Trojan.Linux.MALXMR.USBLKT26` |
| VIPRE | `Application.Generic.37095009` |
| Varist | `E64/ABApplication.GJ` |
| alibabacloud | `Miner:Linux/CoinMiner.APE` |

### [c7937a0589cfc76c51ef…](https://bazaar.abuse.ch/sample/c7937a0589cfc76c51ef46b2f4e5b5d7e3da42bf01740baebe5e3d45c8cb0b88/) ⭐ **WOCHEN-SAMPLE**

- **Familie:** ConnectWise
- **Erkannt von:** 29 von 74 Engines (39.2%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Unwanted-Program ( 005c6d501 )
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Trojan:Win32/Suschil!rfn`

**Erkennende Engines (29/74):**

| Engine | Erkannter Name |
|--------|----------------|
| Antiy-AVL | `RiskWare[RemoteAdmin]/MSIL.ConnectWise` |
| Bkav | `W32.Malware.CE6D6E6` |
| Cylance | `Unsafe` |
| DeepInstinct | `MALICIOUS` |
| ESET-NOD32 | `Win32/RemoteAdmin.ConnectWiseControl.E potentially unsafe application` |
| Elastic | `malicious (high confidence)` |
| Fortinet | `W32/PossibleThreat` |
| GData | `Win32.Trojan.Agent.TQDT4J` |
| Google | `Detected` |
| Ikarus | `PUA.MSIL.ConnectWise` |
| K7AntiVirus | `Unwanted-Program ( 005c6d501 )` |
| K7GW | `Unwanted-Program ( 005c6d501 )` |
| Kingsoft | `Win32.HACKTOOL.RemoteAdmin.v` |
| Lionic | `Trojan.Win32.ConnectWise.4!c` |
| Malwarebytes | `RiskWare.ConnectWise.Abused` |
| Microsoft 🛡️ | `Trojan:Win32/Suschil!rfn` |
| NANO-Antivirus | `Trojan.Win32.Drop.llafhv` |
| Paloalto | `generic.ml` |
| Panda | `Trj/PhxBzA.A` |
| Rising | `Trojan.Generic!8.C3 (CLOUD)` |
| SentinelOne | `Static AI - Suspicious PE` |
| Symantec | `ML.Attribute.HighConfidence` |
| Tencent | `Trojan.Win32.Agent.16004532` |
| TrendMicro-HouseCall | `TROJ_GEN.R002H06K926` |
| VBA32 | `BScope.Riskware.ConnectWise` |
| Varist | `W32/ConnectWise.B.gen!Eldorado` |
| VirIT | `Trojan.Win32.GenusC.IHR` |
| Zillya | `Tool.Convagent.Win32.869` |
| huorong | `HackTool/ConnectWiseControl.i` |


## Top Tags

- **exe** (27×)
- **elf** (23×)
- **Prometei** (11×)
- **ClickFix** (8×)
- **signed** (8×)
- **Mirai** (8×)
- **Foxveil** (7×)
- **Mach-O** (7×)
- **macho** (7×)
- **macOS** (7×)
- **AMOS** (6×)
- **cowrie** (6×)
- **honeypot** (6×)
- **sh** (6×)
- **msstore** (6×)

## Änderungen – 24h-Vergleich

- ↑ **unbekannt** +19 (22→41)
- ↓ **Prometei** -2 (13→11)
- ↓ **Mirai** -23 (31→8)
- neu: **njrat** (3)
- ↑ **AMOS** +1 (2→3)
- neu: **RemcosRAT** (2)
- neu: **AgentTesla** (2)
- neu: **Quakbot** (2)
- ↑ **RustyStealer** +1 (1→2)
- neu: **DarkCoreRAT** (2)
- weg: **Snowlight** (war 5)
- weg: **CatStorm** (war 4)
- weg: **VShell** (war 4)
- weg: **SalatStealer** (war 2)
- weg: **QuasarRAT** (war 2)
- weg: **RevStealer** (war 2)
- weg: **WannaCry** (war 2)

## Änderungen – 7d-Vergleich

- ↑ **unbekannt** +5 (36→41)
- ↑ **Prometei** +4 (7→11)
- ↓ **Mirai** -10 (18→8)
- ↑ **njrat** +2 (1→3)
- neu: **AMOS** (3)
- ↑ **RemcosRAT** +1 (1→2)
- neu: **AgentTesla** (2)
- neu: **Quakbot** (2)
- neu: **RustyStealer** (2)
- neu: **DarkCoreRAT** (2)
- weg: **EasyShell** (war 4)
- weg: **WARDENStealer** (war 2)
- weg: **Snowlight** (war 4)
- weg: **CatStorm** (war 3)
- weg: **FunStealer** (war 3)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 11.090 MB |
| σ Dateigröße | 23.982 MB |
| Ø Risiko-Score | 56.1/100 |
| Ø Klassifikations-Konfidenz | 58.2% |
| Samples mit VT | 5/83 |
| Samples mit MITRE | 16/83 |
| Eindeutige Familien | 17 |
| Eindeutige Tags | 71 |
| Unbekannte Familien | 13 (15.7%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 01:48 | [af44f7f68c81…](https://bazaar.abuse.ch/sample/af44f7f68c8125291e680ab8ad808dac8d5ade7eee24b84b65373c007be21707/) | `elf` | Prometei | 43.3 | – | – | 🇩🇪DE |
| 01:32 | [bdc756be5348…](https://bazaar.abuse.ch/sample/bdc756be5348b34547d85032ba8697a97b5e2369bf13b0f44c233d43d9563d5a/) | `macho` | unbekannt | 32.5 | – | – | 🇺🇸US |
| 01:17 | [599593cc7e19…](https://bazaar.abuse.ch/sample/599593cc7e19578a7ef601b5d3ed018e55441d7da444cfc1b7dafa140ec15c17/) | `apk` | unbekannt | 42.8 | – | – | 🌐JP |
| 01:12 | [39a2c421b8c5…](https://bazaar.abuse.ch/sample/39a2c421b8c59957acd37fc6806380e1df4c6e50d8d4e2dba3e894248f88385c/) | `vbs` | unbekannt | 38.5 | – | – | 🌐CH |
| 01:12 | [cb6f9a560320…](https://bazaar.abuse.ch/sample/cb6f9a560320b9d1b4ab9dc3e81af9bcc1d456b8c426bf18e0e807d32506ac1e/) | `macho` | unbekannt | 32.1 | – | – | 🇺🇸US |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 30.11.2026 01:51 UTC*