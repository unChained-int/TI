# MalwareBazaar – 26.12.2026 18:41 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `93ef52eef6e78c673491…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **47** |
| Höchster Score | **87.8/100** – 795d367f34bcf623… |
| Häufigste Familie | **unbekannt** (55x) |
| Häufigster Typ | **elf** (63x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 3 Samples |
| MITRE gemappt | 36 Samples |
| Ø Dateigröße | 3.09 MB (σ=6.72) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 63 | 62.4%  ████████████ |
| `apk` | 14 | 13.9%  ██ |
| `exe` | 9 | 8.9%  █ |
| `sh` | 7 | 6.9%  █ |
| `zip` | 4 | 4.0%   |
| `msi` | 3 | 3.0%   |
| `lnk` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 55 | 54.5% |
| 2 | Mirai | 32 | 31.7% |
| 3 | Prometei | 4 | 4.0% |
| 4 | njrat | 3 | 3.0% |
| 5 | SalatStealer | 3 | 3.0% |
| 6 | RatHat | 2 | 2.0% |
| 7 | Mozi | 1 | 1.0% |
| 8 | Ngioweb | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Botnet/IoT | 33 | 32.7% | 95% |
| Linux-Malware | 31 | 30.7% | 45% |
| RAT | 9 | 8.9% | 82% |
| Android-Malware | 8 | 7.9% | 45% |
| Andere / Unbekannt | 7 | 6.9% | 20% |
| Infostealer | 6 | 5.9% | 75% |
| Windows-Malware | 5 | 5.0% | 35% |
| Cryptominer | 1 | 1.0% | 75% |
| Loader | 1 | 1.0% | 75% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 47 | 46.5% |
| 🟠 HOCH | 3 | 3.0% |
| 🟡 MITTEL | 44 | 43.6% |
| 🟢 NIEDRIG | 7 | 6.9% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [795d367f34bcf6…](https://bazaar.abuse.ch/sample/795d367f34bcf6231c44263743a4649e4ceedd9ddd4d079b693820db6825e57d/) | njrat | RAT | **87.8** | 🔴 KRITISCH | – | – | ? |
| [a3a66f21e20338…](https://bazaar.abuse.ch/sample/a3a66f21e2033833424647ef14ea6b232869b293b7d2aa1f90bcb8bde7c2846f/) | njrat | RAT | **87.8** | 🔴 KRITISCH | – | – | ? |
| [c032477a7b63f7…](https://bazaar.abuse.ch/sample/c032477a7b63f71f65d4071383ba726b6e37c47b54f9bcbc186c8c426960f241/) | Mirai | Botnet/IoT | **84.1** | 🔴 KRITISCH | – | – | ? |
| [e6acbe98140ca1…](https://bazaar.abuse.ch/sample/e6acbe98140ca1648337bdb0644052b61c95d86436691ce55632bb71b46a93e2/) | Mirai | Botnet/IoT | **84.1** | 🔴 KRITISCH | – | – | ? |
| [ee483bfa70398a…](https://bazaar.abuse.ch/sample/ee483bfa70398a16d97ceea1d892c2a15908a7fd5ee409d5e0f36df4be2213e8/) | Mirai | Botnet/IoT | **84.1** | 🔴 KRITISCH | – | – | ? |
| [de6d2e3505fb93…](https://bazaar.abuse.ch/sample/de6d2e3505fb930aa0e2396c7904cb15601ffc7c522abb97fd6a59971193f4cf/) | Mirai | Botnet/IoT | **84.1** | 🔴 KRITISCH | – | – | ? |
| [d7bbc5d4ef612d…](https://bazaar.abuse.ch/sample/d7bbc5d4ef612db143ef9aece42ba239aa7362eb1544f39d007fdfdbfadac25b/) | Mirai | Botnet/IoT | **84.1** | 🔴 KRITISCH | – | – | ? |
| [25436488d30d84…](https://bazaar.abuse.ch/sample/25436488d30d84d8a8e0013ce649be8f0ae0f9c4da71bf1db8d08fb6c964c626/) | Mirai | Botnet/IoT | **83.9** | 🔴 KRITISCH | – | – | ? |
| [2c0ed938d53899…](https://bazaar.abuse.ch/sample/2c0ed938d53899ff754e062609272c7f2d32fa81c9c574618a9c51ebe23faaf9/) | Mirai | Botnet/IoT | **83.7** | 🔴 KRITISCH | – | – | ? |
| [b9c333fd0a4590…](https://bazaar.abuse.ch/sample/b9c333fd0a4590a4b174d37043aa05815a77f1f3ccad4999373cd575dfb327b6/) | Mirai | Botnet/IoT | **82.8** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.0% Erkennungsrate (6876/8486 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.0% | 6876/8486 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.4% | 6572/8486 |
| 6 | Ad-Aware | 75.0% | 3/4 |
| 7 | Kaspersky | 74.8% | 6347/8485 |
| 8 | Google | 71.3% | 6048/8482 |
| 9 | Rising | 68.6% | 5824/8486 |
| 10 | Tamiza | 66.5% | 127/191 |
| 11 | Varist | 66.0% | 5598/8481 |
| 12 | Tencent | 65.0% | 5371/8260 |
| 13 | Avast | 64.7% | 5487/8482 |
| 14 | AVG | 64.7% | 5487/8481 |
| 15 | huorong | 61.2% | 5184/8477 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 72 | 71.3% |
| 🤖 Android | 14 | 13.9% |
| 🪟 Windows | 13 | 12.9% |
| 📦 Archiv | 2 | 2.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 84 | 83.2% |
| APK-Sideloading | 14 | 13.9% |
| Trojanisierte Software | 3 | 3.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 68 | 67.3% |
| 2 | 🇺🇸 US | 20 | 19.8% |
| 3 | 🇫🇷 FR | 4 | 4.0% |
| 4 | 🇳🇱 NL | 4 | 4.0% |
| 5 | 🇨🇦 CA | 2 | 2.0% |
| 6 | 🇨🇭 CH | 1 | 1.0% |
| 7 | 🇭🇺 HU | 1 | 1.0% |
| 8 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 36 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 33 |
| Lateral Movement | 33 |
| Command and Control | 3 |
| Collection | 3 |

<details><summary>795d367f34bcf6231c44… – njrat | 🔴 KRITISCH 87.8/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>a3a66f21e20338334246… – njrat | 🔴 KRITISCH 87.8/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>c032477a7b63f71f65d4… – Mirai | 🔴 KRITISCH 84.1/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>e6acbe98140ca1648337… – Mirai | 🔴 KRITISCH 84.1/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>ee483bfa70398a16d97c… – Mirai | 🔴 KRITISCH 84.1/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [fb48ba305ce79f94daa5…](https://bazaar.abuse.ch/sample/fb48ba305ce79f94daa520097e994500dbb8911606bba827a0ea5c72b586070f/)

- **Familie:** Mirai
- **Erkannt von:** 18 von 74 Engines (24.3%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:Mirai-COW [Trj]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (18/74):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:Mirai-COW [Trj]` |
| Antiy-AVL | `Trojan[Backdoor]/Linux.Mirai` |
| Avast | `ELF:Mirai-COW [Trj]` |
| Avast-Mobile | `ELF:Mirai-COW [Trj]` |
| Avira | `TR/LINUX.Mirai.COW` |
| Cynet | `Malicious (score: 99)` |
| ESET-NOD32 | `Linux/Mirai_AGen.AIH trojan` |
| Elastic | `Linux.Generic.Threat` |
| F-Secure | `Trojan.TR/LINUX.Mirai.COW` |
| Google | `Detected` |
| Ikarus | `Linux.Bot` |
| McAfeeD | `Trojan:Linux/Mirai.ERC` |
| Microsoft 🛡️ | `Trojan:Linux/Mirai.Z!MTB` |
| Rising | `Backdoor.Mirai/Linux!1.11724 (CLASSIC)` |
| SentinelOne | `Static AI - Malicious ELF` |
| Tamiza | `Backdoor:Linux/Gafgyt.B` |
| Varist | `E32/Mirai.DK.gen!Eldorado` |
| huorong | `Backdoor/Linux.Mirai.fo` |

### [c48547f121d4f9daae56…](https://bazaar.abuse.ch/sample/c48547f121d4f9daae563cbdeed30e4fed02a8b565116b1501ca99c230b8261b/)

- **Familie:** Mirai
- **Erkannt von:** 20 von 74 Engines (27.0%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:Mirai-BJH [Trj]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (20/74):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:Mirai-BJH [Trj]` |
| AhnLab-V3 | `Linux/Mirai.Gen35` |
| Avast | `ELF:Mirai-BJH [Trj]` |
| Avast-Mobile | `ELF:Mirai-BJI [Trj]` |
| Avira | `TR/LINUX.Mirai.BJH` |
| ClamAV | `Unix.Dropper.Mirai-7135925-0` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.Mirai.10589` |
| F-Secure | `Trojan.TR/LINUX.Mirai.BJH` |
| Google | `Detected` |
| Kaspersky | `HEUR:Backdoor.Linux.Mirai.hv` |
| McAfeeD | `Trojan:Script/Dirtydecrypt.EAA` |
| Microsoft 🛡️ | `Trojan:Script/Wacatac.C!ml` |
| Rising | `Backdoor.Mirai/Linux!1.144FF (CLASSIC)` |
| SentinelOne | `Static AI - Malicious ELF` |
| Sophos | `Linux/DDoS-CI` |
| Tamiza | `Trojan:Linux/KworkerMasq.T3` |
| Tencent | `Backdoor.Linux.Mirai.prira` |
| ZoneAlarm | `Linux/DDoS-CI` |
| huorong | `Trojan/Linux.Mirai.hs` |

### [93ef52eef6e78c673491…](https://bazaar.abuse.ch/sample/93ef52eef6e78c673491e3decdf35a93371a8fdbcfe95815980eef4a64e80440/) ⭐ **WOCHEN-SAMPLE**

- **Familie:** njrat
- **Erkannt von:** 60 von 74 Engines (81.1%)
- **Erkennungsqualität:** ✅ GUT ERKANNT
- **Häufigster Name:** Gen:Heur.MSIL.Krypt.!cdmip!.2
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Gen:Heur.MSIL.Krypt.!cdmip!.2`

**Erkennende Engines (60/74):**

| Engine | Erkannter Name |
|--------|----------------|
| APEX | `Malicious` |
| AVG | `Win32:MalwareX-gen [Klg]` |
| AhnLab-V3 | `Malware/Win.Reputation.R816169` |
| Antiy-AVL | `Trojan/MSIL.Bladabindi` |
| Arcabit | `Trojan.MSIL.Krypt.!cdmip!.2` |
| Avast | `Win32:MalwareX-gen [Klg]` |
| Avira | `TR/Dropper.Gen` |
| BitDefender 🛡️ | `Gen:Heur.MSIL.Krypt.!cdmip!.2` |
| Bkav | `W32.Malware.803B3CCC` |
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
| Lionic | `Trojan.Win32.Bladabindi.l!c` |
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
| Skyhigh | `GenericRXKJ-UU!175EEF13A31C` |
| Sophos | `Troj/MSIL-TMU` |
| Symantec | `Backdoor.Ratenjay!gen3` |
| Tamiza | `Backdoor:MSIL/NjRAT.T1` |
| Tencent | `Trojan.Msil.Bladabindi.16009413` |
| Trapmine | `malicious.moderate.ml.score` |
| TrellixENS | `GenericRXKJ-UU!175EEF13A31C` |
| TrendMicro | `Backdoor.MSIL.BLADABINDI.USBLLD26` |
| TrendMicro-HouseCall | `Trojan.Win32.VSX.PE04CAV` |
| VBA32 | `Trojan.MSIL.Bladabindi.Heur` |
| VIPRE | `Gen:Heur.MSIL.Krypt.!cdmip!.2` |
| Varist | `W32/Bladabindi.HK.gen!Eldorado` |
| VirIT | `Trojan.Win32.MSIL_Heur.A` |
| Webroot | `W32.Malware.gen` |
| Zillya | `Trojan.Bladabindi.Win32.194814` |
| ZoneAlarm | `Troj/MSIL-TMU` |
| alibabacloud | `Trojan:MSIL/Bladabindi.HTZ2XJC` |
| huorong | `Trojan/MSIL.Agent.q` |


## Top Tags

- **elf** (64×)
- **Mirai** (33×)
- **honeypot** (22×)
- **Torii** (19×)
- **x86_64** (16×)
- **apk** (14×)
- **TAJAPPS** (14×)
- **signed** (10×)
- **exe** (8×)
- **sh** (7×)
- **RatHat** (4×)
- **ssh** (4×)
- **zip** (4×)
- **Prometei** (4×)
- **Fakebankcardkit** (3×)

## Änderungen – 24h-Vergleich

- ↑ **unbekannt** +21 (34→55)
- ↓ **Mirai** -22 (54→32)
- ↑ **Prometei** +1 (3→4)
- ↑ **njrat** +2 (1→3)
- neu: **SalatStealer** (3)
- neu: **RatHat** (2)
- neu: **Mozi** (1)
- neu: **Ngioweb** (1)
- weg: **Snowlight** (war 2)

## Änderungen – 7d-Vergleich

- ↑ **unbekannt** +12 (43→55)
- ↓ **Mirai** -5 (37→32)
- ↓ **Prometei** -1 (5→4)
- ↑ **njrat** +2 (1→3)
- neu: **SalatStealer** (3)
- neu: **RatHat** (2)
- neu: **Mozi** (1)
- neu: **Ngioweb** (1)
- weg: **VisionBot** (war 3)
- weg: **FunStealer** (war 3)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 3.090 MB |
| σ Dateigröße | 6.717 MB |
| Ø Risiko-Score | 59.8/100 |
| Ø Klassifikations-Konfidenz | 64.8% |
| Samples mit VT | 3/101 |
| Samples mit MITRE | 36/101 |
| Eindeutige Familien | 8 |
| Eindeutige Tags | 45 |
| Unbekannte Familien | 7 (6.9%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 18:18 | [2c4cb0cff9e8…](https://bazaar.abuse.ch/sample/2c4cb0cff9e87feaf4bb93a37a9081d9cf3b347831976f925e07e40229fa420c/) | `apk` | unbekannt | 80.9 | – | – | 🇺🇸US |
| 18:17 | [9251f9474329…](https://bazaar.abuse.ch/sample/9251f9474329a3c4a52e45e2399bef6ca3fde951b67ebb284baf999affb24691/) | `apk` | unbekannt | 43.0 | – | – | 🇺🇸US |
| 18:14 | [7349b210aa29…](https://bazaar.abuse.ch/sample/7349b210aa2945ab37f214e1c8de08c08627deed0c702591c962a262f43a5c40/) | `sh` | unbekannt | 32.3 | – | – | 🇩🇪DE |
| 18:10 | [f109b1ba191e…](https://bazaar.abuse.ch/sample/f109b1ba191e95ee5bd10d7556582aa9aa6214a914364839b5ad631e3bdaef56/) | `elf` | unbekannt | 42.9 | – | – | 🇩🇪DE |
| 18:10 | [c032477a7b63…](https://bazaar.abuse.ch/sample/c032477a7b63f71f65d4071383ba726b6e37c47b54f9bcbc186c8c426960f241/) | `elf` | Mirai | 84.1 | – | – | 🇩🇪DE |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 26.12.2026 18:41 UTC*