# MalwareBazaar – 18.12.2026 23:26 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `9052573ef6bc5a1d9b49…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **63** |
| Höchster Score | **88.2/100** – da69d964cabf881a… |
| Häufigste Familie | **Mirai** (44x) |
| Häufigster Typ | **elf** (60x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 4 Samples |
| MITRE gemappt | 46 Samples |
| Ø Dateigröße | 6.71 MB (σ=25.15) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 60 | 59.4%  ███████████ |
| `exe` | 29 | 28.7%  █████ |
| `zip` | 5 | 5.0%   |
| `sh` | 3 | 3.0%   |
| `msi` | 1 | 1.0%   |
| `ps1` | 1 | 1.0%   |
| `jar` | 1 | 1.0%   |
| `tar` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | Mirai | 44 | 43.6% |
| 2 | unbekannt | 35 | 34.7% |
| 3 | VisionBot | 9 | 8.9% |
| 4 | RemusStealer | 4 | 4.0% |
| 5 | Prometei | 2 | 2.0% |
| 6 | CoinMiner | 2 | 2.0% |
| 7 | njrat | 2 | 2.0% |
| 8 | Win64:Evo-gen [Trj] | 1 | 1.0% |
| 9 | MalwareX-gen [Pws] | 1 | 1.0% |
| 10 | Tofsee | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Botnet/IoT | 44 | 43.6% | 95% |
| Linux-Malware | 17 | 16.8% | 45% |
| Windows-Malware | 12 | 11.9% | 35% |
| Infostealer | 10 | 9.9% | 75% |
| RAT | 6 | 5.9% | 82% |
| Andere / Unbekannt | 5 | 5.0% | 20% |
| Trojaner | 4 | 4.0% | 68% |
| Cryptominer | 2 | 2.0% | 75% |
| Skript/Dropper | 1 | 1.0% | 35% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 63 | 62.4% |
| 🟠 HOCH | 3 | 3.0% |
| 🟡 MITTEL | 30 | 29.7% |
| 🟢 NIEDRIG | 5 | 5.0% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [da69d964cabf88…](https://bazaar.abuse.ch/sample/da69d964cabf881a9e2dadc876e55b010cd8383b9142de9e75310e446d10f94a/) | njrat | RAT | **88.2** | 🔴 KRITISCH | – | – | ? |
| [9ac27ebd19ab76…](https://bazaar.abuse.ch/sample/9ac27ebd19ab76fafc35e1e3fcb06b2eb4c5baa07597ee9834e1cf86cead64e2/) | Mirai | Botnet/IoT | **87.9** | 🔴 KRITISCH | 2.7% | ⚠️ KAUM ERKANNT | ✗ |
| [b7ef9eb2bab443…](https://bazaar.abuse.ch/sample/b7ef9eb2bab443edb31837f7e2be3478684f876b43d07877fa1ceeb7d228fb2b/) | njrat | RAT | **87.5** | 🔴 KRITISCH | – | – | ? |
| [deba588c379b66…](https://bazaar.abuse.ch/sample/deba588c379b6657429e945920d876ccdf64b2aa2457bbeeecf6b4a7d049f053/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [ff817889b163ca…](https://bazaar.abuse.ch/sample/ff817889b163ca7d4191c162f3161308448b2a963a9674a65ff468b5000230a4/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [a58e0a431510bc…](https://bazaar.abuse.ch/sample/a58e0a431510bca9215c7f1e2ab6b6b16d8b098ac04aacade1a7c0dc943c09f1/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [cf31f93e2f4dfb…](https://bazaar.abuse.ch/sample/cf31f93e2f4dfb39497addd77890c70ce29f18e4656aca7f4c5f4841119c967a/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [1f4661a8313a3a…](https://bazaar.abuse.ch/sample/1f4661a8313a3a4872b3b04481304a810a389e305de689066456257731c39ffc/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [7e20da3c2102e6…](https://bazaar.abuse.ch/sample/7e20da3c2102e6b98153b310de929916cdfcbe631e071e59bb63e934245e9f76/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [cc62a789dac997…](https://bazaar.abuse.ch/sample/cc62a789dac997db15799d5e324e7eecd2034040fb4e0dfc6e74ff10a61d74f7/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.0% Erkennungsrate (6775/8365 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.0% | 6775/8365 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.5% | 6479/8365 |
| 6 | Kaspersky | 75.1% | 6283/8364 |
| 7 | Ad-Aware | 75.0% | 3/4 |
| 8 | Google | 71.2% | 5955/8361 |
| 9 | Rising | 68.6% | 5737/8365 |
| 10 | Varist | 66.1% | 5524/8360 |
| 11 | Tencent | 65.2% | 5308/8139 |
| 12 | Avast | 64.7% | 5410/8361 |
| 13 | AVG | 64.7% | 5410/8360 |
| 14 | Tamiza | 61.6% | 45/73 |
| 15 | huorong | 61.2% | 5111/8356 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 63 | 62.4% |
| 🪟 Windows | 31 | 30.7% |
| 📦 Archiv | 5 | 5.0% |
| ❓ Unbekannt | 2 | 2.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 99 | 98.0% |
| Trojanisierte Software | 1 | 1.0% |
| MaaS-Loader | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 35 | 34.7% |
| 2 | 🇺🇸 US | 21 | 20.8% |
| 3 | 🇳🇱 NL | 14 | 13.9% |
| 4 | 🇦🇹 AT | 13 | 12.9% |
| 5 | 🇫🇷 FR | 6 | 5.9% |
| 6 | 🇭🇺 HU | 3 | 3.0% |
| 7 | 🇨🇦 CA | 2 | 2.0% |
| 8 | 🇪🇸 ES | 2 | 2.0% |
| 9 | 🌐 CL | 1 | 1.0% |
| 10 | 🇨🇭 CH | 1 | 1.0% |
| 11 | 🇯🇵 JP | 1 | 1.0% |
| 12 | 🇧🇷 BR | 1 | 1.0% |
| 13 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 46 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 44 |
| Lateral Movement | 44 |
| Command and Control | 2 |
| Collection | 2 |

<details><summary>da69d964cabf881a9e2d… – njrat | 🔴 KRITISCH 88.2/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>9ac27ebd19ab76fafc35… – Mirai | 🔴 KRITISCH 87.9/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>b7ef9eb2bab443edb318… – njrat | 🔴 KRITISCH 87.5/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>deba588c379b6657429e… – Mirai | 🔴 KRITISCH 84.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>ff817889b163ca7d4191… – Mirai | 🔴 KRITISCH 84.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [9ac27ebd19ab76fafc35…](https://bazaar.abuse.ch/sample/9ac27ebd19ab76fafc35e1e3fcb06b2eb4c5baa07597ee9834e1cf86cead64e2/)

- **Familie:** Mirai
- **Erkannt von:** 2 von 73 Engines (2.7%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** Static AI - Malicious ELF
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (2/73):**

| Engine | Erkannter Name |
|--------|----------------|
| SentinelOne | `Static AI - Malicious ELF` |
| Tamiza | `ML:Linux/Generic.T5` |

### [e085740f54beca6e596d…](https://bazaar.abuse.ch/sample/e085740f54beca6e596d72849a11aa8c740ef7639d747d35742afa4559015fc1/)

- **Familie:** Win64:Evo-gen [Trj]
- **Erkannt von:** 20 von 73 Engines (27.4%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Win64:Evo-gen [Trj]
- **VT-Reputation:** -49
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (20/73):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `Win64:Evo-gen [Trj]` |
| AhnLab-V3 | `Infostealer/Win.Lzveil.R813254` |
| Avast | `Win64:Evo-gen [Trj]` |
| Avira | `TR/W64.Evo` |
| CrowdStrike | `win/malicious_confidence_60% (D)` |
| Cynet | `Malicious (score: 99)` |
| DeepInstinct | `MALICIOUS` |
| ESET-NOD32 | `WinGo/Kryptik.AAR trojan` |
| Elastic | `malicious (high confidence)` |
| F-Secure | `Trojan.TR/W64.Evo` |
| Fortinet | `W64/Vidar.YI!tr` |
| Google | `Detected` |
| Ikarus | `Trojan.WinGo.Crypt` |
| Malwarebytes | `Malware.AI.3437755683` |
| MaxSecure | `Trojan.W32.031226.Evo.a.swat.YR` |
| McAfeeD | `ti!E085740F54BE` |
| Symantec | `ML.Attribute.HighConfidence` |
| Tamiza | `ML:Win64/Generic.T5` |
| Varist | `W64/WinGo.J.gen!Eldorado` |
| huorong | `Backdoor/W64.Remus.a` |

### [aeb7c896392a69abae5c…](https://bazaar.abuse.ch/sample/aeb7c896392a69abae5c32ad2d006b86bbfba3134ff5c0b3c4ec3db6095758ad/)

- **Familie:** MalwareX-gen [Pws]
- **Erkannt von:** 19 von 73 Engines (26.0%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** MalwareX-gen [Pws]
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (19/73):**

| Engine | Erkannter Name |
|--------|----------------|
| APEX | `Malicious` |
| AVG | `MalwareX-gen [Pws]` |
| Avast | `MalwareX-gen [Pws]` |
| CrowdStrike | `win/malicious_confidence_70% (D)` |
| Cylance | `Unsafe` |
| Elastic | `malicious (high confidence)` |
| Google | `Detected` |
| Ikarus | `Trojan.Win64.Crypt` |
| Kingsoft | `Win32.Troj.Undef.a` |
| MaxSecure | `Trojan.W32.251126.WardenStealer.a.swat.YR` |
| Microsoft 🛡️ | `Trojan:Win32/Wacatac.C!ml` |
| Rising | `Trojan.Kryptik@AI.80 (RDML:8+JPcUFhBDSAtWm3vcd1lg)` |
| Sangfor | `Trojan.Win32.Save.a` |
| SentinelOne | `Static AI - Suspicious PE` |
| Sophos | `Generic ML PUA (PUA)` |
| Symantec | `ML.Attribute.HighConfidence` |
| Tamiza | `ML:Win64/Generic.T5` |
| Tencent | `Trojan.Win64.Shellcoderunner.16009525` |
| Trapmine | `suspicious.low.ml.score` |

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

- **Mirai** (44×)
- **elf** (41×)
- **exe** (21×)
- **honeypot** (13×)
- **upx-dec** (12×)
- **upx** (12×)
- **Torii** (9×)
- **stealer** (9×)
- **VisionBot** (8×)
- **zip** (5×)
- **arm** (4×)
- **chrome-extension** (4×)
- **roblox** (4×)
- **SilverFox** (4×)
- **ValleyRAT** (4×)

## Änderungen – 24h-Vergleich

- ↑ **Mirai** +23 (21→44)
- ↓ **unbekannt** -18 (53→35)
- ↑ **VisionBot** +7 (2→9)
- neu: **RemusStealer** (4)
- ↓ **Prometei** -5 (7→2)
- ↓ **CoinMiner** -1 (3→2)
- neu: **Win64:Evo-gen [Trj]** (1)
- neu: **MalwareX-gen [Pws]** (1)
- weg: **WARDENStealer** (war 2)

## Änderungen – 7d-Vergleich

- ↑ **Mirai** +21 (23→44)
- ↓ **unbekannt** -19 (54→35)
- neu: **RemusStealer** (4)
- ↓ **Prometei** -3 (5→2)
- ↑ **CoinMiner** +1 (1→2)
- neu: **njrat** (2)
- neu: **Win64:Evo-gen [Trj]** (1)
- neu: **MalwareX-gen [Pws]** (1)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 6.712 MB |
| σ Dateigröße | 25.150 MB |
| Ø Risiko-Score | 67.1/100 |
| Ø Klassifikations-Konfidenz | 70.9% |
| Samples mit VT | 4/101 |
| Samples mit MITRE | 46/101 |
| Eindeutige Familien | 10 |
| Eindeutige Tags | 44 |
| Unbekannte Familien | 5 (5.0%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 23:17 | [da3dbd6a2fa4…](https://bazaar.abuse.ch/sample/da3dbd6a2fa49bac6c2cf6a2530ec4716ff8f002f803fcd12fe17349790bc79b/) | `sh` | unbekannt | 32.6 | – | – | 🇩🇪DE |
| 23:17 | [deba588c379b…](https://bazaar.abuse.ch/sample/deba588c379b6657429e945920d876ccdf64b2aa2457bbeeecf6b4a7d049f053/) | `elf` | Mirai | 84.4 | – | – | 🇩🇪DE |
| 23:17 | [ff817889b163…](https://bazaar.abuse.ch/sample/ff817889b163ca7d4191c162f3161308448b2a963a9674a65ff468b5000230a4/) | `elf` | Mirai | 84.4 | – | – | 🌐CA |
| 23:17 | [a58e0a431510…](https://bazaar.abuse.ch/sample/a58e0a431510bca9215c7f1e2ab6b6b16d8b098ac04aacade1a7c0dc943c09f1/) | `elf` | Mirai | 84.4 | – | – | 🇩🇪DE |
| 23:17 | [cf31f93e2f4d…](https://bazaar.abuse.ch/sample/cf31f93e2f4dfb39497addd77890c70ce29f18e4656aca7f4c5f4841119c967a/) | `elf` | Mirai | 84.4 | – | – | 🇩🇪DE |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 18.12.2026 23:26 UTC*