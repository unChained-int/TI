# MalwareBazaar – 16.12.2026 02:01 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `dca3fbe174b1693ef8f5…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **53** |
| Höchster Score | **84.5/100** – bd5c5617f9fba4d3… |
| Häufigste Familie | **Mirai** (53x) |
| Häufigster Typ | **elf** (91x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 2 Samples |
| MITRE gemappt | 53 Samples |
| Ø Dateigröße | 1.78 MB (σ=2.61) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 91 | 90.1%  ██████████████████ |
| `exe` | 5 | 5.0%   |
| `sh` | 5 | 5.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | Mirai | 53 | 52.5% |
| 2 | unbekannt | 38 | 37.6% |
| 3 | Prometei | 7 | 6.9% |
| 4 | VisionBot | 2 | 2.0% |
| 5 | ConnectWise | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Botnet/IoT | 53 | 52.5% | 95% |
| Linux-Malware | 39 | 38.6% | 45% |
| Windows-Malware | 4 | 4.0% | 35% |
| Andere / Unbekannt | 4 | 4.0% | 20% |
| Trojaner | 1 | 1.0% | 65% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 53 | 52.5% |
| 🟠 HOCH | 1 | 1.0% |
| 🟡 MITTEL | 43 | 42.6% |
| 🟢 NIEDRIG | 4 | 4.0% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [bd5c5617f9fba4…](https://bazaar.abuse.ch/sample/bd5c5617f9fba4d3df889dfd8c63ac792c08b1f27fe32e88293ea55225861812/) | Mirai | Botnet/IoT | **84.5** | 🔴 KRITISCH | – | – | ? |
| [98f929d594bb7d…](https://bazaar.abuse.ch/sample/98f929d594bb7d862dc25f5d1df4075937f7c6b67ee620433aca94f925ce9280/) | Mirai | Botnet/IoT | **84.5** | 🔴 KRITISCH | – | – | ? |
| [b6317b6be677c6…](https://bazaar.abuse.ch/sample/b6317b6be677c68eaeb7b8811fd92289de2750b0c4ecc8c5bf4121942789382d/) | Mirai | Botnet/IoT | **84.5** | 🔴 KRITISCH | – | – | ? |
| [f5c1ccae6e8616…](https://bazaar.abuse.ch/sample/f5c1ccae6e86169c5d8aafb253113f41477978d3dcd6272883fc18846c8ad064/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [aff363bdc2d260…](https://bazaar.abuse.ch/sample/aff363bdc2d2604173d5e52f8e9e0a845dece1cf97b9d8f9f4fae0a64849a589/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [57c3ccfd0fc08e…](https://bazaar.abuse.ch/sample/57c3ccfd0fc08ef437fc197f1ddb946e958b6970827a5294696f0098948e9401/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [494782ca39f98c…](https://bazaar.abuse.ch/sample/494782ca39f98c155e4ee49e41b839b35541f52b76bc231dcaf287352ed863bf/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [17505959314ca4…](https://bazaar.abuse.ch/sample/17505959314ca4c17e678bd9aaac8887eb2f399670f266e38d9df91395b9a19b/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [20e9733740a9a6…](https://bazaar.abuse.ch/sample/20e9733740a9a653ce6da39f736e43b2e779ab6733a87b29deba1b3efad27253/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [5ed8a6730339e9…](https://bazaar.abuse.ch/sample/5ed8a6730339e99e3ba7862ca1baee34027b69c7566e4e37d44f57dc0a8b3ffa/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.1% Erkennungsrate (6753/8326 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.1% | 6753/8326 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.5% | 6450/8326 |
| 6 | Kaspersky | 75.3% | 6268/8325 |
| 7 | Ad-Aware | 75.0% | 3/4 |
| 8 | Google | 71.3% | 5932/8322 |
| 9 | Rising | 68.6% | 5708/8326 |
| 10 | Varist | 66.1% | 5502/8321 |
| 11 | Tencent | 65.3% | 5292/8100 |
| 12 | Avast | 64.8% | 5393/8322 |
| 13 | AVG | 64.8% | 5393/8321 |
| 14 | huorong | 61.2% | 5094/8317 |
| 15 | McAfeeD | 61.1% | 5080/8318 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 96 | 95.0% |
| 🪟 Windows | 5 | 5.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 101 | 100.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 89 | 88.1% |
| 2 | 🇳🇱 NL | 6 | 5.9% |
| 3 | 🇺🇸 US | 2 | 2.0% |
| 4 | 🇫🇷 FR | 2 | 2.0% |
| 5 | 🇪🇸 ES | 1 | 1.0% |
| 6 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 53 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 53 |
| Lateral Movement | 53 |

<details><summary>bd5c5617f9fba4d3df88… – Mirai | 🔴 KRITISCH 84.5/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>98f929d594bb7d862dc2… – Mirai | 🔴 KRITISCH 84.5/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>b6317b6be677c68eaeb7… – Mirai | 🔴 KRITISCH 84.5/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>f5c1ccae6e86169c5d8a… – Mirai | 🔴 KRITISCH 84.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>aff363bdc2d2604173d5… – Mirai | 🔴 KRITISCH 84.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [abd2fe1ca9477d23dc2b…](https://bazaar.abuse.ch/sample/abd2fe1ca9477d23dc2bb69fe9d6712ab769759ed62c23f26fd9892fcaa60e5d/)

- **Familie:** Mirai
- **Erkannt von:** 34 von 73 Engines (46.6%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Gen:Variant.Linux.Mirai.36
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Gen:Variant.Linux.Mirai.36`

**Erkennende Engines (34/73):**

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
| ESET-NOD32 | `Linux/Mirai.CJR trojan` |
| Emsisoft | `Gen:Variant.Linux.Mirai.36 (B)` |
| F-Secure | `Trojan.TR/LINUX.Mirai.CLQ` |
| Fortinet | `ELF/Mirai.FSZ!tr` |
| GData | `Linux.Trojan.Gafgyt.B` |
| Google | `Detected` |
| Ikarus | `Trojan.Linux.Mirai` |
| Kaspersky | `HEUR:Backdoor.Linux.Mirai.oc` |
| Lionic | `Trojan.ELF.Mirai.4!c` |
| McAfeeD | `Trojan:Linux/Mirai.EQY` |
| MicroWorld-eScan | `Gen:Variant.Linux.Mirai.36` |
| Microsoft 🛡️ | `Backdoor:Linux/Gafgyt.BA!xp` |
| Rising | `Backdoor.Mirai/Linux!1.14B75 (CLASSIC)` |
| Sangfor | `Suspicious.Linux.Save.a` |
| SentinelOne | `Static AI - Malicious ELF` |
| Sophos | `Mal/Generic-S` |
| Tamiza | `Backdoor:Linux/Gafgyt.B` |
| Tencent | `Backdoor.Linux.Mirai.ck` |
| VIPRE | `Gen:Variant.Linux.Mirai.36` |
| Varist | `E32/Gafgyt.C.gen!Camelot` |
| huorong | `Trojan/Linux.Mirai.au!crit` |

### [dca3fbe174b1693ef8f5…](https://bazaar.abuse.ch/sample/dca3fbe174b1693ef8f56558e13ae06ad583fe48711a977e4c44af00fe532000/) ⭐ **WOCHEN-SAMPLE**

- **Familie:** ConnectWise
- **Erkannt von:** 24 von 73 Engines (32.9%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** RemoteTool ( 005d29b61 )
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (24/73):**

| Engine | Erkannter Name |
|--------|----------------|
| Cylance | `Unsafe` |
| DeepInstinct | `MALICIOUS` |
| DrWeb | `Program.RemoteAdmin.975` |
| ESET-NOD32 | `Win32/RemoteAdmin.ConnectWiseControl.Q potentially unsafe application` |
| Google | `Detected` |
| Ikarus | `Win32.SuspectCrc` |
| Jiangmin | `Trojan.Agent.edgo` |
| K7AntiVirus | `RemoteTool ( 005d29b61 )` |
| K7GW | `RemoteTool ( 005d29b61 )` |
| Kaspersky | `not-a-virus:HEUR:RemoteAdmin.Win32.ConnectWise.gen` |
| Kingsoft | `Win32.HACKTOOL.RemoteAdmin.v` |
| Lionic | `Riskware.Win32.ConnectWise.1!c` |
| MaxSecure | `Trojan.Malware.331091061.susgen` |
| Microsoft 🛡️ | `Trojan:Win32/Qwexlafiba!rfn` |
| NANO-Antivirus | `Riskware.Win32.RemoteAdmin.ljylbz` |
| Rising | `Hacktool.ConnectWiseControl!8.17790 (CLOUD)` |
| SentinelOne | `Static AI - Suspicious PE` |
| Tencent | `Hacktool.Win32.ScreenConnect.16007504` |
| TrellixENS | `Artemis!4A1EBF59ACEB` |
| VBA32 | `BScope.Riskware.ConnectWise` |
| Varist | `W32/ConnectWise.AB.gen!Eldorado` |
| VirIT | `Trojan.Win32.GenusC.IYJ` |
| Yandex | `Riskware.RemoteAdmin!O4vT/8AeK2A` |
| huorong | `HackTool/ConnectWiseControl.i` |


## Top Tags

- **elf** (91×)
- **Mirai** (53×)
- **Torii** (51×)
- **Prometei** (7×)
- **upx-dec** (6×)
- **upx** (6×)
- **sh** (5×)
- **exe** (4×)
- **signed** (2×)
- **VisionBot** (2×)
- **ClickFix** (1×)
- **Efimer** (1×)
- **cowrie** (1×)
- **honeypot** (1×)
- **ssh** (1×)

## Änderungen – 24h-Vergleich

- ↑ **Mirai** +26 (27→53)
- ↓ **unbekannt** -9 (47→38)
- ↑ **Prometei** +2 (5→7)
- ↓ **VisionBot** -10 (12→2)
- weg: **Snowlight** (war 3)
- weg: **AsyncRAT** (war 2)

## Änderungen – 7d-Vergleich

- ↑ **Mirai** +19 (34→53)
- ↑ **unbekannt** +2 (36→38)
- ↑ **Prometei** +2 (5→7)
- ↓ **VisionBot** -10 (12→2)
- ↓ **ConnectWise** -1 (2→1)
- weg: **Snowlight** (war 2)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 1.778 MB |
| σ Dateigröße | 2.611 MB |
| Ø Risiko-Score | 64.1/100 |
| Ø Klassifikations-Konfidenz | 70.0% |
| Samples mit VT | 2/101 |
| Samples mit MITRE | 53/101 |
| Eindeutige Familien | 5 |
| Eindeutige Tags | 15 |
| Unbekannte Familien | 4 (4.0%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 02:00 | [93a90d51817d…](https://bazaar.abuse.ch/sample/93a90d51817d649bdbd4ed4c2641741923c4ce0c77dfa61889644167976f2f5e/) | `exe` | unbekannt | 39.1 | – | – | 🇺🇸US |
| 01:57 | [128c2ebda7c5…](https://bazaar.abuse.ch/sample/128c2ebda7c581b53b01d12948af5621871eacd22d74848fcdd1f5a97e3cadee/) | `elf` | unbekannt | 43.3 | – | – | 🇳🇱NL |
| 01:56 | [1f0c993af9b2…](https://bazaar.abuse.ch/sample/1f0c993af9b25850537405681c4a9f08cdc6513acf3c09a3199a645884f3da4d/) | `elf` | unbekannt | 43.3 | – | – | 🇩🇪DE |
| 01:55 | [607e658b7174…](https://bazaar.abuse.ch/sample/607e658b717417168c0e8787255f2b20659635703b70a50a52f3cfb8315c05ce/) | `elf` | unbekannt | 43.3 | – | – | 🇩🇪DE |
| 01:55 | [f57a7c58d94e…](https://bazaar.abuse.ch/sample/f57a7c58d94e3a255f6a9c471b5f314ef024e4fa7a300bebce81bbe9178493a3/) | `elf` | unbekannt | 43.3 | – | – | 🇩🇪DE |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 16.12.2026 02:01 UTC*