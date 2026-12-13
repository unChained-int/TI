# MalwareBazaar – 13.12.2026 01:52 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `dca3fbe174b1693ef8f5…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **36** |
| Höchster Score | **84.3/100** – b9e43fe1757b265f… |
| Häufigste Familie | **unbekannt** (57x) |
| Häufigster Typ | **elf** (85x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 5 Samples |
| MITRE gemappt | 32 Samples |
| Ø Dateigröße | 4.30 MB (σ=9.75) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 85 | 84.2%  ████████████████ |
| `macho` | 10 | 9.9%  █ |
| `dll` | 3 | 3.0%   |
| `exe` | 2 | 2.0%   |
| `sh` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 57 | 56.4% |
| 2 | Mirai | 32 | 31.7% |
| 3 | Prometei | 7 | 6.9% |
| 4 | AGC trojan | 1 | 1.0% |
| 5 | Trojan.Generic.41211969 | 1 | 1.0% |
| 6 | Bindshell | 1 | 1.0% |
| 7 | Trojan ( 700000201 ) | 1 | 1.0% |
| 8 | ConnectWise | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Linux-Malware | 50 | 49.5% | 45% |
| Botnet/IoT | 33 | 32.7% | 94% |
| Loader | 10 | 9.9% | 75% |
| Windows-Malware | 3 | 3.0% | 35% |
| Trojaner | 3 | 3.0% | 65% |
| Andere / Unbekannt | 1 | 1.0% | 20% |
| Backdoor | 1 | 1.0% | 65% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 36 | 35.6% |
| 🟠 HOCH | 11 | 10.9% |
| 🟡 MITTEL | 53 | 52.5% |
| 🟢 NIEDRIG | 1 | 1.0% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [b9e43fe1757b26…](https://bazaar.abuse.ch/sample/b9e43fe1757b265f8f447db054a1a855517ccf8c972aa6556ce18eb003ef14fa/) | Mirai | Botnet/IoT | **84.3** | 🔴 KRITISCH | – | – | ? |
| [4e22d77aaf434a…](https://bazaar.abuse.ch/sample/4e22d77aaf434a6947656f2dd57cc687e47853f03f40489a1c82d577dac1e394/) | Mirai | Botnet/IoT | **84.3** | 🔴 KRITISCH | – | – | ? |
| [3f0d9796139100…](https://bazaar.abuse.ch/sample/3f0d979613910015e6b502ecc2d961c6a7a30ba17451573beb5c101277dbd824/) | Mirai | Botnet/IoT | **84.3** | 🔴 KRITISCH | – | – | ? |
| [caba07a6e13940…](https://bazaar.abuse.ch/sample/caba07a6e13940888e2a95449232bdab2bf3dc09cb00c5e932d49b0e15e2456e/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |
| [f711f0238ab7b6…](https://bazaar.abuse.ch/sample/f711f0238ab7b625a07768c94a73eeeec755ac1e86e3c0e338dd5dc4eb75f31e/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |
| [a844717a8695aa…](https://bazaar.abuse.ch/sample/a844717a8695aa75e8c1d0656923fbc577205255d43ff50a0178cc35b1e7ae42/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |
| [1a1dd505caed66…](https://bazaar.abuse.ch/sample/1a1dd505caed6619ab3b58902902e1134107c62fc08a220400414df8bf38a72d/) | Mirai | Botnet/IoT | **84.1** | 🔴 KRITISCH | – | – | ? |
| [5d654f61189b1e…](https://bazaar.abuse.ch/sample/5d654f61189b1e83ea61b7f9562049e85762ffb18d5313776d20e4bcac48e028/) | Mirai | Botnet/IoT | **84.1** | 🔴 KRITISCH | – | – | ? |
| [53cd5c1a109961…](https://bazaar.abuse.ch/sample/53cd5c1a109961d9855284649aea01d95fc2447e3e91ed92418f84237c1e2a44/) | Mirai | Botnet/IoT | **84.1** | 🔴 KRITISCH | – | – | ? |
| [d0d4b82c97cf5f…](https://bazaar.abuse.ch/sample/d0d4b82c97cf5fdea8c09f85dc2741e5cfddd7b363d5ac3e689736e55a28de27/) | Mirai | Botnet/IoT | **84.1** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.1% Erkennungsrate (6739/8311 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.1% | 6739/8311 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.5% | 6439/8311 |
| 6 | Kaspersky | 75.3% | 6256/8310 |
| 7 | Ad-Aware | 75.0% | 3/4 |
| 8 | Google | 71.3% | 5919/8307 |
| 9 | Rising | 68.6% | 5699/8311 |
| 10 | Varist | 66.1% | 5492/8306 |
| 11 | Tencent | 65.3% | 5282/8085 |
| 12 | Avast | 64.8% | 5384/8307 |
| 13 | AVG | 64.8% | 5384/8306 |
| 14 | huorong | 61.2% | 5082/8302 |
| 15 | McAfeeD | 61.1% | 5076/8303 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 86 | 85.1% |
| 🍎 macOS | 10 | 9.9% |
| 🪟 Windows | 5 | 5.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 91 | 90.1% |
| MaaS-Loader | 10 | 9.9% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 86 | 85.1% |
| 2 | 🇺🇸 US | 10 | 9.9% |
| 3 | 🇫🇷 FR | 4 | 4.0% |
| 4 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 32 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 32 |
| Lateral Movement | 32 |

<details><summary>b9e43fe1757b265f8f44… – Mirai | 🔴 KRITISCH 84.3/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>4e22d77aaf434a694765… – Mirai | 🔴 KRITISCH 84.3/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>3f0d979613910015e6b5… – Mirai | 🔴 KRITISCH 84.3/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>caba07a6e13940888e2a… – Mirai | 🔴 KRITISCH 84.2/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>f711f0238ab7b625a077… – Mirai | 🔴 KRITISCH 84.2/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [f77a812a4bb3f59c92e3…](https://bazaar.abuse.ch/sample/f77a812a4bb3f59c92e3b2bcee57cafb8f87573756dbd4ebd361617c37581e53/)

- **Familie:** AGC trojan
- **Erkannt von:** 9 von 73 Engines (12.3%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Linux/Mirai_AGen.AGC trojan
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (9/73):**

| Engine | Erkannter Name |
|--------|----------------|
| Antiy-AVL | `Trojan[Backdoor]/Linux.Mirai` |
| Avira | `TR/LINUX.Mirai.NP` |
| Cynet | `Malicious (score: 99)` |
| ESET-NOD32 | `Linux/Mirai_AGen.AGC trojan` |
| F-Secure | `Trojan.TR/LINUX.Mirai.NP` |
| Google | `Detected` |
| Ikarus | `Trojan.Linux.Mirai` |
| Microsoft 🛡️ | `Backdoor:Linux/Mirai.FG!MTB` |
| Varist | `E32/Mirai.FG.gen!Eldorado` |

### [b9f69a59fbd3be633080…](https://bazaar.abuse.ch/sample/b9f69a59fbd3be6330803663e21751ce395025eac49e10cab15cb1c76e8d1188/)

- **Familie:** Trojan.Generic.41211969
- **Erkannt von:** 26 von 73 Engines (35.6%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Trojan.Generic.41211969
- **VT-Reputation:** 0
- **Microsoft Defender:** ✓ **JA** – `Trojan.Generic.41211969`

**Erkennende Engines (26/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Trojan.Generic.41211969` |
| Arcabit | `Trojan.Generic.D274D841` |
| BitDefender 🛡️ | `Trojan.Generic.41211969` |
| CTX | `elf.trojan.generic` |
| DrWeb | `Linux.DDoS.3453` |
| ESET-NOD32 | `Linux/Flooder.Agent.PH trojan` |
| Emsisoft | `Trojan.Generic.41211969 (B)` |
| Fortinet | `Linux/Agent.PH!tr` |
| GData | `Trojan.Generic.41211969` |
| Google | `Detected` |
| Ikarus | `Trojan.Linux.Flooder` |
| K7GW | `Trojan ( 00411a411 )` |
| Lionic | `Trojan.Linux.Flooder.4!c` |
| MaxSecure | `Trojan.Malware.283528963.susgen.npe` |
| McAfeeD | `ti!B9F69A59FBD3` |
| MicroWorld-eScan | `Trojan.Generic.41211969` |
| Microsoft 🛡️ | `Trojan:Linux/Multiverze!rfn` |
| Rising | `Hacktool.Flooder/Linux!8.137D3 (CLOUD)` |
| Sophos | `Mal/Generic-S` |
| Symantec | `Trojan.Gen.NPE` |
| Tencent | `Malware.Linux.Generic.1c0d2acb` |
| TrendMicro | `Trojan.Linux.MULTIVERZE.USBLL526` |
| TrendMicro-HouseCall | `Trojan.Linux.MULTIVERZE.USBLL526` |
| VIPRE | `Trojan.Generic.41211969` |
| Varist | `E64/ABTrojan.UVJZ-` |
| alibabacloud | `Trojan:Linux/Flooder.Akgpp` |

### [1b4f9cc6d9b01926de47…](https://bazaar.abuse.ch/sample/1b4f9cc6d9b01926de47dcea711eda52b272ddf3adb715fcd7f523561e2471ff/)

- **Familie:** Bindshell
- **Erkannt von:** 4 von 73 Engines (5.5%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** Backdoor/Linux.Bindshell.f
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (4/73):**

| Engine | Erkannter Name |
|--------|----------------|
| DrWeb | `Linux.BackDoor.Shell.204` |
| ESET-NOD32 | `Linux/Agent.BUF trojan` |
| Tencent | `Malware.Linux.Generic.1c0ceba2` |
| huorong | `Backdoor/Linux.Bindshell.f` |

### [0bf6b985c6b81e771a61…](https://bazaar.abuse.ch/sample/0bf6b985c6b81e771a61ba0401dc5e449e886fad429296bb64a47f6592a9b4e7/)

- **Familie:** Trojan ( 700000201 )
- **Erkannt von:** 9 von 73 Engines (12.3%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Trojan ( 700000201 )
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (9/73):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `Win32:MalwareX-gen [Misc]` |
| Avast | `Win32:MalwareX-gen [Misc]` |
| Avira | `TR/W32.Agent` |
| Elastic | `malicious (moderate confidence)` |
| F-Secure | `Trojan.TR/W32.Agent` |
| K7AntiVirus | `Trojan ( 700000201 )` |
| K7GW | `Trojan ( 700000201 )` |
| SentinelOne | `Static AI - Suspicious PE` |
| VirIT | `Trojan.Win32.Genus.LUJ` |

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
| Lionic | `Riskware.Win32.ConnectWiseControl.1!c` |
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

- **elf** (85×)
- **Mirai** (32×)
- **Torii** (23×)
- **ClickFix** (10×)
- **Foxveil** (10×)
- **loader** (10×)
- **Mach-O** (10×)
- **macho** (10×)
- **macOS** (10×)
- **Prometei** (7×)
- **dll** (3×)
- **SilentLoop** (3×)
- **UAC-0244** (3×)
- **sh** (1×)
- **exe** (1×)

## Änderungen – 24h-Vergleich

- ↑ **unbekannt** +23 (34→57)
- ↓ **Mirai** -9 (41→32)
- ↓ **Prometei** -2 (9→7)
- neu: **AGC trojan** (1)
- neu: **Trojan.Generic.41211969** (1)
- neu: **Bindshell** (1)
- neu: **Trojan ( 700000201 )** (1)
- weg: **CoinMiner** (war 7)
- weg: **AsyncRAT** (war 3)
- weg: **Snowlight** (war 2)

## Änderungen – 7d-Vergleich

- ↑ **unbekannt** +14 (43→57)
- ↑ **Mirai** +13 (19→32)
- ↑ **Prometei** +2 (5→7)
- neu: **AGC trojan** (1)
- neu: **Trojan.Generic.41211969** (1)
- neu: **Bindshell** (1)
- neu: **Trojan ( 700000201 )** (1)
- ↓ **ConnectWise** -1 (2→1)
- weg: **Snowlight** (war 4)
- weg: **njrat** (war 2)
- weg: **VShell** (war 4)
- weg: **CoinMiner** (war 3)
- weg: **DDoSAgent** (war 2)
- weg: **VisionBot** (war 5)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 4.302 MB |
| σ Dateigröße | 9.754 MB |
| Ø Risiko-Score | 60.4/100 |
| Ø Klassifikations-Konfidenz | 64.3% |
| Samples mit VT | 5/101 |
| Samples mit MITRE | 32/101 |
| Eindeutige Familien | 8 |
| Eindeutige Tags | 16 |
| Unbekannte Familien | 1 (1.0%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 01:44 | [c0839cca49f8…](https://bazaar.abuse.ch/sample/c0839cca49f828a9688eb2ac655f9e5b2a86a8f1d40d4c51ab6c659b067c10f8/) | `macho` | unbekannt | 75.0 | – | – | 🇺🇸US |
| 01:39 | [78cbf4d50f01…](https://bazaar.abuse.ch/sample/78cbf4d50f0105868a57bbac60cd184dca068072beb31afa43000c9fbd056ca6/) | `elf` | Prometei | 43.2 | – | – | 🇩🇪DE |
| 01:38 | [b9e43fe1757b…](https://bazaar.abuse.ch/sample/b9e43fe1757b265f8f447db054a1a855517ccf8c972aa6556ce18eb003ef14fa/) | `elf` | Mirai | 84.3 | – | – | 🇩🇪DE |
| 01:36 | [4e22d77aaf43…](https://bazaar.abuse.ch/sample/4e22d77aaf434a6947656f2dd57cc687e47853f03f40489a1c82d577dac1e394/) | `elf` | Mirai | 84.3 | – | – | 🇩🇪DE |
| 01:35 | [3f0d97961391…](https://bazaar.abuse.ch/sample/3f0d979613910015e6b502ecc2d961c6a7a30ba17451573beb5c101277dbd824/) | `elf` | Mirai | 84.3 | – | – | 🇩🇪DE |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 13.12.2026 01:52 UTC*