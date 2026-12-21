# MalwareBazaar – 21.12.2026 22:53 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `9052573ef6bc5a1d9b49…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **48** |
| Höchster Score | **84.3/100** – 3b632fb8e89ae544… |
| Häufigste Familie | **unbekannt** (52x) |
| Häufigster Typ | **elf** (70x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 5 Samples |
| MITRE gemappt | 42 Samples |
| Ø Dateigröße | 1.34 MB (σ=3.63) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 70 | 69.3%  █████████████ |
| `exe` | 10 | 9.9%  █ |
| `sh` | 4 | 4.0%   |
| `zip` | 4 | 4.0%   |
| `apk` | 3 | 3.0%   |
| `iso` | 3 | 3.0%   |
| `js` | 2 | 2.0%   |
| `jar` | 1 | 1.0%   |
| `msi` | 1 | 1.0%   |
| `pdf` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 52 | 51.5% |
| 2 | Mirai | 42 | 41.6% |
| 3 | ConnectWise | 3 | 3.0% |
| 4 | RustyStealer | 1 | 1.0% |
| 5 | CoinMiner | 1 | 1.0% |
| 6 | Prometei | 1 | 1.0% |
| 7 | Tofsee | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Botnet/IoT | 42 | 41.6% | 95% |
| Linux-Malware | 28 | 27.7% | 45% |
| Andere / Unbekannt | 11 | 10.9% | 20% |
| Windows-Malware | 7 | 6.9% | 35% |
| RAT | 3 | 3.0% | 75% |
| Infostealer | 2 | 2.0% | 75% |
| Loader | 2 | 2.0% | 75% |
| Skript/Dropper | 2 | 2.0% | 35% |
| Cryptominer | 1 | 1.0% | 75% |
| Maldoc | 1 | 1.0% | 35% |
| Backdoor | 1 | 1.0% | 75% |
| Trojaner | 1 | 1.0% | 65% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 48 | 47.5% |
| 🟠 HOCH | 4 | 4.0% |
| 🟡 MITTEL | 38 | 37.6% |
| 🟢 NIEDRIG | 11 | 10.9% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [3b632fb8e89ae5…](https://bazaar.abuse.ch/sample/3b632fb8e89ae54461e75f4e882399243f3569bedbd4d7d00d78c8005017e245/) | Mirai | Botnet/IoT | **84.3** | 🔴 KRITISCH | – | – | ? |
| [ce719bdaffcc2b…](https://bazaar.abuse.ch/sample/ce719bdaffcc2bb8de75ba4a84c2d9e67dd93615f14e8518ad0931b66c8cadab/) | Mirai | Botnet/IoT | **84.3** | 🔴 KRITISCH | – | – | ? |
| [a45e4ba55238e5…](https://bazaar.abuse.ch/sample/a45e4ba55238e504ac0e6f8e844dea01248447bf3ee1fed7ca26cad4fdbbb3e4/) | Mirai | Botnet/IoT | **84.3** | 🔴 KRITISCH | – | – | ? |
| [21f464f37e9f72…](https://bazaar.abuse.ch/sample/21f464f37e9f724ff0d7cb1fb564da35d6f6b74b646172b924b6dbb4599f4e1a/) | Mirai | Botnet/IoT | **84.1** | 🔴 KRITISCH | – | – | ? |
| [31aa2f6a1bc201…](https://bazaar.abuse.ch/sample/31aa2f6a1bc201b7116120d7324a66dc47d4401e7f5693a8969a58383d55417b/) | Mirai | Botnet/IoT | **84.0** | 🔴 KRITISCH | – | – | ? |
| [feb6a29da9b26e…](https://bazaar.abuse.ch/sample/feb6a29da9b26e871ba0a486fb88dd3537fbcebdfe1a2750396a135fc23a38c6/) | Mirai | Botnet/IoT | **83.9** | 🔴 KRITISCH | 13.5% | 🟡 SCHWACH ERKANNT | ✗ |
| [f62ce8e3e2d5c1…](https://bazaar.abuse.ch/sample/f62ce8e3e2d5c13b1fd884d1f7713a0081801d622ed645f29094dbc54efcd5cb/) | Mirai | Botnet/IoT | **83.2** | 🔴 KRITISCH | – | – | ? |
| [67a614be4c7589…](https://bazaar.abuse.ch/sample/67a614be4c75893b7c684c67d828fc7cc24e671b98b170820468bcbe9f0f951c/) | Mirai | Botnet/IoT | **83.2** | 🔴 KRITISCH | – | – | ? |
| [008add0afd2d8d…](https://bazaar.abuse.ch/sample/008add0afd2d8dd6885a7b40396a710bd385c6b24e148577d58fdae0fc3a13b0/) | Mirai | Botnet/IoT | **83.2** | 🔴 KRITISCH | – | – | ? |
| [2d0fe83d9241e0…](https://bazaar.abuse.ch/sample/2d0fe83d9241e0128c23ed01ea17d721fe91d6487bb30537da3424d8c39790ee/) | Mirai | Botnet/IoT | **83.2** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.0% Erkennungsrate (6817/8415 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.0% | 6817/8415 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.5% | 6520/8415 |
| 6 | Ad-Aware | 75.0% | 3/4 |
| 7 | Kaspersky | 74.9% | 6306/8414 |
| 8 | Google | 71.3% | 5993/8411 |
| 9 | Rising | 68.6% | 5775/8415 |
| 10 | Varist | 66.0% | 5554/8410 |
| 11 | Tencent | 65.1% | 5329/8189 |
| 12 | Avast | 64.7% | 5440/8411 |
| 13 | AVG | 64.7% | 5440/8410 |
| 14 | Tamiza | 63.1% | 77/122 |
| 15 | huorong | 61.1% | 5138/8406 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 77 | 76.2% |
| 🪟 Windows | 12 | 11.9% |
| 📦 Archiv | 5 | 5.0% |
| ❓ Unbekannt | 3 | 3.0% |
| 🤖 Android | 3 | 3.0% |
| 📄 Dokument | 1 | 1.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 92 | 91.1% |
| APK-Sideloading | 3 | 3.0% |
| MaaS-Loader | 2 | 2.0% |
| Drive-By / Exploit-Kit | 2 | 2.0% |
| Trojanisierte Software | 1 | 1.0% |
| Phishing / E-Mail-Anhang | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 66 | 65.3% |
| 2 | 🇭🇺 HU | 10 | 9.9% |
| 3 | 🇫🇷 FR | 7 | 6.9% |
| 4 | 🇺🇸 US | 6 | 5.9% |
| 5 | 🇳🇱 NL | 5 | 5.0% |
| 6 | 🇪🇸 ES | 2 | 2.0% |
| 7 | 🇨🇭 CH | 1 | 1.0% |
| 8 | 🇨🇿 CZ | 1 | 1.0% |
| 9 | 🇧🇷 BR | 1 | 1.0% |
| 10 | 🇨🇦 CA | 1 | 1.0% |
| 11 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 42 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 42 |
| Lateral Movement | 42 |

<details><summary>3b632fb8e89ae54461e7… – Mirai | 🔴 KRITISCH 84.3/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>ce719bdaffcc2bb8de75… – Mirai | 🔴 KRITISCH 84.3/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>a45e4ba55238e504ac0e… – Mirai | 🔴 KRITISCH 84.3/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>21f464f37e9f724ff0d7… – Mirai | 🔴 KRITISCH 84.1/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>31aa2f6a1bc201b71161… – Mirai | 🔴 KRITISCH 84.0/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [5e499442ae6a3b67d354…](https://bazaar.abuse.ch/sample/5e499442ae6a3b67d35424bfc06d5cef6c952964979d6370bcafb9d0b1a60cff/)

- **Familie:** Mirai
- **Erkannt von:** 15 von 74 Engines (20.3%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:Mirai-DDO [Trj]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (15/74):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:Mirai-DDO [Trj]` |
| Antiy-AVL | `Trojan/Linux.Mirai` |
| Avast | `ELF:Mirai-DDO [Trj]` |
| Avira | `TR/LINUX.Mirai.DDO` |
| Cynet | `Malicious (score: 99)` |
| ESET-NOD32 | `Linux/Mirai_AGen.AHD trojan` |
| F-Secure | `Trojan.TR/LINUX.Mirai.DDO` |
| Fortinet | `ELF/Mirai_AGen.AHC!tr` |
| Google | `Detected` |
| Ikarus | `Trojan.Linux.MiraiTR` |
| Lionic | `Trojan.ELF.Mirai.4!c` |
| McAfeeD | `Trojan:Linux/Mirai.ERC` |
| Microsoft 🛡️ | `Trojan:Linux/Mirai.Y!MTB` |
| Sangfor | `Suspicious.Linux.Save.a` |
| Tamiza | `Backdoor:Linux/Gafgyt.B` |

### [feb6a29da9b26e871ba0…](https://bazaar.abuse.ch/sample/feb6a29da9b26e871ba0a486fb88dd3537fbcebdfe1a2750396a135fc23a38c6/)

- **Familie:** Mirai
- **Erkannt von:** 10 von 74 Engines (13.5%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:Mirai-BNB [Trj]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (10/74):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:Mirai-BNB [Trj]` |
| Antiy-AVL | `Trojan[Backdoor]/Linux.Gafgyt` |
| Avast | `ELF:Mirai-BNB [Trj]` |
| Avast-Mobile | `ELF:Mirai-BND [Trj]` |
| Avira | `TR/LINUX.Mirai.BNB` |
| ClamAV | `Unix.Trojan.Mirai-10058997-0` |
| Cynet | `Malicious (score: 99)` |
| F-Secure | `Trojan.TR/LINUX.Mirai.BNB` |
| Lionic | `Trojan.ELF.Mirai.4!c` |
| Microsoft 🛡️ | `Trojan:Script/Wacatac.C!ml` |

### [50f53907f78fed1c9500…](https://bazaar.abuse.ch/sample/50f53907f78fed1c950086a916ead4f2bc1894cb70387c509627dfb1a6e24547/)

- **Familie:** Mirai
- **Erkannt von:** 16 von 74 Engines (21.6%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:Mirai-DDO [Trj]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (16/74):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:Mirai-DDO [Trj]` |
| Antiy-AVL | `Trojan/Linux.Mirai` |
| Avast | `ELF:Mirai-DDO [Trj]` |
| Avast-Mobile | `FileRepMalware [Trj]` |
| Avira | `TR/LINUX.Mirai.DDO` |
| Cynet | `Malicious (score: 99)` |
| F-Secure | `Trojan.TR/LINUX.Mirai.DDO` |
| Fortinet | `ELF/Mirai_AGen.AHC!tr` |
| Google | `Detected` |
| Ikarus | `Trojan.Linux.MiraiTR` |
| Lionic | `Trojan.ELF.Mirai.4!c` |
| McAfeeD | `Trojan:Linux/Mirai.ERC` |
| Microsoft 🛡️ | `Trojan:Linux/Mirai.Y!MTB` |
| Sangfor | `Suspicious.Linux.Save.a` |
| Sophos | `Mal/Generic-S` |
| Tamiza | `Backdoor:Linux/Gafgyt.B` |

### [61b2537b6d4b19d26a32…](https://bazaar.abuse.ch/sample/61b2537b6d4b19d26a329adf1459042a44f8f245a9eb8a3389fec32cfcc30563/)

- **Familie:** Mirai
- **Erkannt von:** 22 von 74 Engines (29.7%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:Mirai-COW [Trj]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (22/74):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:Mirai-COW [Trj]` |
| Antiy-AVL | `Trojan[Backdoor]/Linux.Mirai` |
| Avast | `ELF:Mirai-COW [Trj]` |
| Avast-Mobile | `ELF:Mirai-COW [Trj]` |
| Avira | `TR/LINUX.Mirai.COW` |
| Cynet | `Malicious (score: 99)` |
| ESET-NOD32 | `Linux/Mirai_AGen.AHC trojan` |
| Elastic | `Linux.Generic.Threat` |
| F-Secure | `Trojan.TR/LINUX.Mirai.COW` |
| Fortinet | `ELF/Mirai_AGen.AHC!tr` |
| Google | `Detected` |
| Ikarus | `Linux.Bot` |
| Lionic | `Trojan.ELF.Mirai.4!c` |
| McAfeeD | `Trojan:Linux/Mirai.ERC` |
| Microsoft 🛡️ | `Backdoor:Linux/Mirai.CC!xp` |
| Rising | `Backdoor.Mirai/Linux!1.11724 (CLASSIC)` |
| Sangfor | `Suspicious.Linux.Save.a` |
| SentinelOne | `Static AI - Malicious ELF` |
| Sophos | `Mal/Generic-S` |
| Tamiza | `Backdoor:Linux/Gafgyt.B` |
| Varist | `E32/Mirai.DK.gen!Eldorado` |
| huorong | `Trojan/Linux.Mirai.jg` |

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

- **elf** (69×)
- **Mirai** (42×)
- **Torii** (31×)
- **exe** (9×)
- **upx-dec** (6×)
- **upx** (6×)
- **honeypot** (5×)
- **sh** (4×)
- **zip** (4×)
- **CVE-2026-142748** (4×)
- **apk** (3×)
- **TAJAPPS** (3×)
- **iso** (3×)
- **nebula-implant** (3×)
- **nemesiis** (3×)

## Änderungen – 24h-Vergleich

- ↑ **unbekannt** +29 (23→52)
- ↑ **Mirai** +6 (36→42)
- ↑ **ConnectWise** +1 (2→3)
- neu: **CoinMiner** (1)
- ↓ **Prometei** -3 (4→1)
- weg: **VisionBot** (war 13)
- weg: **FunStealer** (war 15)

## Änderungen – 7d-Vergleich

- ↑ **unbekannt** +3 (49→52)
- ↑ **Mirai** +18 (24→42)
- ↑ **ConnectWise** +2 (1→3)
- neu: **RustyStealer** (1)
- ↓ **Prometei** -4 (5→1)
- weg: **VisionBot** (war 10)
- weg: **FunStealer** (war 2)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 1.342 MB |
| σ Dateigröße | 3.633 MB |
| Ø Risiko-Score | 60.6/100 |
| Ø Klassifikations-Konfidenz | 65.0% |
| Samples mit VT | 5/101 |
| Samples mit MITRE | 42/101 |
| Eindeutige Familien | 7 |
| Eindeutige Tags | 52 |
| Unbekannte Familien | 11 (10.9%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 22:51 | [ab6d2966993e…](https://bazaar.abuse.ch/sample/ab6d2966993ee58251d5e0da26638a0cae141f19cbe8284fb7fdc9e08b86170a/) | `sh` | unbekannt | 32.7 | – | – | 🇩🇪DE |
| 22:51 | [3532bd2b9bbd…](https://bazaar.abuse.ch/sample/3532bd2b9bbdc604f90a42b2fc7d932263d0d7961a240f37a74d515684450700/) | `sh` | unbekannt | 32.7 | – | – | 🇩🇪DE |
| 22:51 | [aeb7bcb63778…](https://bazaar.abuse.ch/sample/aeb7bcb637783e6a4420e53ef921d44a7f2ef6a1a2f7f9b5f1c831783b535b4f/) | `elf` | unbekannt | 43.3 | – | – | 🇩🇪DE |
| 22:49 | [60c53f602966…](https://bazaar.abuse.ch/sample/60c53f602966366bcf07f544e3bddfd3a471041ad5a95b91d787281550433929/) | `zip` | unbekannt | 32.7 | – | – | 🌐CH |
| 22:46 | [f30f96e1a188…](https://bazaar.abuse.ch/sample/f30f96e1a18836f418eb3ccd2b010249d7a6467e0811f12fb07aa5bb4bfbf651/) | `jar` | unbekannt | 32.6 | – | – | 🌐CZ |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 21.12.2026 22:53 UTC*