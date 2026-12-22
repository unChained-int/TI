# MalwareBazaar – 22.12.2026 13:46 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `9052573ef6bc5a1d9b49…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **36** |
| Höchster Score | **84.3/100** – cf628a07a58cb8ed… |
| Häufigste Familie | **unbekannt** (63x) |
| Häufigster Typ | **exe** (90x) |
| Hauptplattform | **Windows** |
| VT-angereichert | 2 Samples |
| MITRE gemappt | 4 Samples |
| Ø Dateigröße | 6.70 MB (σ=14.17) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `exe` | 90 | 89.1%  █████████████████ |
| `elf` | 6 | 5.9%  █ |
| `sh` | 3 | 3.0%   |
| `apk` | 2 | 2.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 63 | 62.4% |
| 2 | FunStealer | 29 | 28.7% |
| 3 | Mirai | 4 | 4.0% |
| 4 | Prometei | 2 | 2.0% |
| 5 | RustyStealer | 2 | 2.0% |
| 6 | Tofsee | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Windows-Malware | 57 | 56.4% | 35% |
| Infostealer | 32 | 31.7% | 75% |
| Botnet/IoT | 4 | 4.0% | 95% |
| Andere / Unbekannt | 3 | 3.0% | 20% |
| Linux-Malware | 2 | 2.0% | 45% |
| Android-Malware | 1 | 1.0% | 45% |
| RAT | 1 | 1.0% | 75% |
| Trojaner | 1 | 1.0% | 65% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 36 | 35.6% |
| 🟠 HOCH | 2 | 2.0% |
| 🟡 MITTEL | 60 | 59.4% |
| 🟢 NIEDRIG | 3 | 3.0% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [cf628a07a58cb8…](https://bazaar.abuse.ch/sample/cf628a07a58cb8ed12a6a431c9333d4f4141fa1bbb9c7556c22ce8f1c8e06cf5/) | Mirai | Botnet/IoT | **84.3** | 🔴 KRITISCH | – | – | ? |
| [374540ab14d9d5…](https://bazaar.abuse.ch/sample/374540ab14d9d5e3064e69f6e987e32cf71f7539989cd9f30e20d77102474752/) | Mirai | Botnet/IoT | **84.3** | 🔴 KRITISCH | – | – | ? |
| [c9e8498ee8cc2a…](https://bazaar.abuse.ch/sample/c9e8498ee8cc2a80b5b48960582ccc4c1350d2ec49f8899d13bfd6f5a883424f/) | Mirai | Botnet/IoT | **84.3** | 🔴 KRITISCH | – | – | ? |
| [1e1025b610c2fc…](https://bazaar.abuse.ch/sample/1e1025b610c2fcc2aa14263ad3f4be3b4acf3eb622d1400303d4b3f11601fb82/) | Mirai | Botnet/IoT | **84.1** | 🔴 KRITISCH | – | – | ? |
| [7804aba82a4d76…](https://bazaar.abuse.ch/sample/7804aba82a4d76fae2d95eddc6a98613eefcc69487d9a99990f459f9fb6c8161/) | FunStealer | Infostealer | **81.9** | 🔴 KRITISCH | – | – | ? |
| [c5f61d015e9231…](https://bazaar.abuse.ch/sample/c5f61d015e923158275d37113ccb0d02fab113a13f8b372d1a62093fa70c0289/) | FunStealer | Infostealer | **81.9** | 🔴 KRITISCH | – | – | ? |
| [1ef68ff3c6448d…](https://bazaar.abuse.ch/sample/1ef68ff3c6448dc8272083ce0b100eaa9e169afc379ccdb35942813be4416103/) | FunStealer | Infostealer | **81.9** | 🔴 KRITISCH | – | – | ? |
| [d170d5b9abe5b3…](https://bazaar.abuse.ch/sample/d170d5b9abe5b3501e932d97af223f49685e1e920ff034c1ced7afa0ac8713e3/) | FunStealer | Infostealer | **81.9** | 🔴 KRITISCH | – | – | ? |
| [95e4bb161c909d…](https://bazaar.abuse.ch/sample/95e4bb161c909d8bddfe5e40bb1a6724d727dd5de035be66a1718d35a65ef0f8/) | FunStealer | Infostealer | **81.9** | 🔴 KRITISCH | – | – | ? |
| [cbe58a1e121489…](https://bazaar.abuse.ch/sample/cbe58a1e121489fb5103f2d55e2c3e6a108387e42542f7721cf99e6bb4bebaa5/) | FunStealer | Infostealer | **81.9** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.0% Erkennungsrate (6822/8421 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.0% | 6822/8421 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.5% | 6525/8421 |
| 6 | Ad-Aware | 75.0% | 3/4 |
| 7 | Kaspersky | 74.9% | 6307/8420 |
| 8 | Google | 71.3% | 5998/8417 |
| 9 | Rising | 68.6% | 5780/8421 |
| 10 | Varist | 66.0% | 5558/8416 |
| 11 | Tencent | 65.1% | 5332/8195 |
| 12 | Avast | 64.7% | 5442/8417 |
| 13 | AVG | 64.7% | 5442/8416 |
| 14 | Tamiza | 62.5% | 80/128 |
| 15 | huorong | 61.1% | 5141/8412 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🪟 Windows | 90 | 89.1% |
| 🐧 Linux | 9 | 8.9% |
| 🤖 Android | 2 | 2.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 99 | 98.0% |
| APK-Sideloading | 2 | 2.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇭🇺 HU | 86 | 85.1% |
| 2 | 🇩🇪 DE | 7 | 6.9% |
| 3 | 🇺🇸 US | 3 | 3.0% |
| 4 | 🇳🇱 NL | 2 | 2.0% |
| 5 | 🇫🇷 FR | 1 | 1.0% |
| 6 | 🇨🇿 CZ | 1 | 1.0% |
| 7 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 4 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 4 |
| Lateral Movement | 4 |

<details><summary>cf628a07a58cb8ed12a6… – Mirai | 🔴 KRITISCH 84.3/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>374540ab14d9d5e3064e… – Mirai | 🔴 KRITISCH 84.3/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>c9e8498ee8cc2a80b5b4… – Mirai | 🔴 KRITISCH 84.3/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>1e1025b610c2fcc2aa14… – Mirai | 🔴 KRITISCH 84.1/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [e66dee26e881361df496…](https://bazaar.abuse.ch/sample/e66dee26e881361df496337f1ee03287d0650c323b8219493fc1e1ea3c5202a9/)

- **Familie:** FunStealer
- **Erkannt von:** 37 von 74 Engines (50.0%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Gen:Variant.Stealer.2112
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Gen:Variant.Stealer.2112`

**Erkennende Engines (37/74):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Gen:Variant.Stealer.2112` |
| APEX | `Malicious` |
| AVG | `Win64:MalwareX-gen [Cryp]` |
| AhnLab-V3 | `Trojan/Win.Generic.R805969` |
| Arcabit | `Trojan.Stealer.D840` |
| Avast | `Win64:MalwareX-gen [Cryp]` |
| Avira | `TR/W64.MalwareX` |
| BitDefender 🛡️ | `Gen:Variant.Stealer.2112` |
| Bkav | `W32.Malware.2782E7AA` |
| CTX | `exe.spyware.generic` |
| CrowdStrike | `win/malicious_confidence_90% (D)` |
| Cylance | `Unsafe` |
| Cynet | `Malicious (score: 99)` |
| DeepInstinct | `MALICIOUS` |
| DrWeb | `Trojan.Packed2.52029` |
| ESET-NOD32 | `Win64/GenKryptik.HVMO trojan` |
| Elastic | `malicious (high confidence)` |
| Emsisoft | `Gen:Variant.Stealer.2112 (B)` |
| F-Secure | `Trojan.TR/W64.MalwareX` |
| Fortinet | `W64/GenKryptik.HVMO!tr` |
| GData | `Gen:Variant.Stealer.2112` |
| Google | `Detected` |
| Ikarus | `Trojan-Spy.Win64.FunStealer` |
| Malwarebytes | `Malware.AI.2728875401` |
| MaxSecure | `Trojan.W32.051126.Lazy.742399.YR` |
| MicroWorld-eScan | `Gen:Variant.Stealer.2112` |
| Microsoft 🛡️ | `Trojan:Win64/Yogi.OR!MTB` |
| Rising | `Trojan.Kryptik@AI.100 (RDML:U0f1E9lWB75D3o9n2LD+Fw)` |
| Sophos | `Troj/Krypt-AZY` |
| Symantec | `ML.Attribute.HighConfidence` |
| Tamiza | `Trojan:Win64/Injects.C` |
| Tencent | `Trojan.Win64.Agent.16006302` |
| VIPRE | `Gen:Variant.Stealer.2112` |
| Varist | `W64/Agent.NNG.gen!Eldorado` |
| Webroot | `Win.Trojan.Gen` |
| ZoneAlarm | `Troj/Krypt-AZY` |
| huorong | `TrojanSpy/W64.Stealer.abc` |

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

- **exe** (89×)
- **FunStealer** (29×)
- **elf** (6×)
- **Mirai** (4×)
- **sh** (3×)
- **Torii** (3×)
- **Prometei** (2×)
- **honeypot** (2×)
- **RustyStealer** (2×)
- **apk** (2×)
- **TAJAPPS** (2×)
- **arm** (1×)
- **telnet** (1×)
- **cowrie** (1×)
- **RatHat** (1×)

## Änderungen – 24h-Vergleich

- ↑ **unbekannt** +24 (39→63)
- ↑ **FunStealer** +14 (15→29)
- ↓ **Mirai** -32 (36→4)
- ↓ **Prometei** -3 (5→2)
- neu: **RustyStealer** (2)

## Änderungen – 7d-Vergleich

- ↑ **unbekannt** +13 (50→63)
- ↑ **FunStealer** +27 (2→29)
- ↓ **Mirai** -20 (24→4)
- ↓ **Prometei** -3 (5→2)
- neu: **RustyStealer** (2)
- weg: **VisionBot** (war 9)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 6.705 MB |
| σ Dateigröße | 14.168 MB |
| Ø Risiko-Score | 54.7/100 |
| Ø Klassifikations-Konfidenz | 50.6% |
| Samples mit VT | 2/101 |
| Samples mit MITRE | 4/101 |
| Eindeutige Familien | 6 |
| Eindeutige Tags | 17 |
| Unbekannte Familien | 3 (3.0%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 13:36 | [ce442c5dca7b…](https://bazaar.abuse.ch/sample/ce442c5dca7b02cb2af230cee022031c2af32137facbdb0c42afbe2b88fb184b/) | `sh` | unbekannt | 32.6 | – | – | 🇩🇪DE |
| 13:36 | [8c862057750c…](https://bazaar.abuse.ch/sample/8c862057750ccb239d17f692d2d5a3ca636c1374b656ecfe071fc976708546d1/) | `elf` | Prometei | 43.2 | – | – | 🇩🇪DE |
| 13:31 | [cf628a07a58c…](https://bazaar.abuse.ch/sample/cf628a07a58cb8ed12a6a431c9333d4f4141fa1bbb9c7556c22ce8f1c8e06cf5/) | `elf` | Mirai | 84.3 | – | – | 🇩🇪DE |
| 13:31 | [374540ab14d9…](https://bazaar.abuse.ch/sample/374540ab14d9d5e3064e69f6e987e32cf71f7539989cd9f30e20d77102474752/) | `elf` | Mirai | 84.3 | – | – | 🇩🇪DE |
| 13:31 | [c9e8498ee8cc…](https://bazaar.abuse.ch/sample/c9e8498ee8cc2a80b5b48960582ccc4c1350d2ec49f8899d13bfd6f5a883424f/) | `elf` | Mirai | 84.3 | – | – | 🇩🇪DE |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 22.12.2026 13:46 UTC*