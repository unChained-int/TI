# MalwareBazaar – 25.12.2026 19:38 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `93ef52eef6e78c673491…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **62** |
| Höchster Score | **82.6/100** – c173fa079b79b4d0… |
| Häufigste Familie | **Mirai** (60x) |
| Häufigster Typ | **elf** (87x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 4 Samples |
| MITRE gemappt | 62 Samples |
| Ø Dateigröße | 1.27 MB (σ=2.78) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 87 | 86.1%  █████████████████ |
| `exe` | 7 | 6.9%  █ |
| `sh` | 5 | 5.0%   |
| `macho` | 1 | 1.0%   |
| `apk` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | Mirai | 60 | 59.4% |
| 2 | unbekannt | 37 | 36.6% |
| 3 | RevStealer | 1 | 1.0% |
| 4 | T5 | 1 | 1.0% |
| 5 | Linux | 1 | 1.0% |
| 6 | njrat | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Botnet/IoT | 60 | 59.4% | 95% |
| Linux-Malware | 27 | 26.7% | 45% |
| Andere / Unbekannt | 5 | 5.0% | 20% |
| Windows-Malware | 4 | 4.0% | 35% |
| Infostealer | 2 | 2.0% | 75% |
| Cryptominer | 1 | 1.0% | 75% |
| Android-Malware | 1 | 1.0% | 45% |
| RAT | 1 | 1.0% | 95% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 62 | 61.4% |
| 🟠 HOCH | 4 | 4.0% |
| 🟡 MITTEL | 30 | 29.7% |
| 🟢 NIEDRIG | 5 | 5.0% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [c173fa079b79b4…](https://bazaar.abuse.ch/sample/c173fa079b79b4d04841505665d8873620c4999f0a1d0441c547d7d43b6bcdb5/) | Mirai | Botnet/IoT | **82.6** | 🔴 KRITISCH | – | – | ? |
| [065a52ff613abe…](https://bazaar.abuse.ch/sample/065a52ff613abee32cda806c693ed1fed59a36e7549b5658875c15cbdc74155b/) | Mirai | Botnet/IoT | **82.6** | 🔴 KRITISCH | – | – | ? |
| [4539059a471ac7…](https://bazaar.abuse.ch/sample/4539059a471ac70616ae2daf63e3e58981b9c8282daa534f2e95383f913588e1/) | Mirai | Botnet/IoT | **82.6** | 🔴 KRITISCH | – | – | ? |
| [a2db3360b71451…](https://bazaar.abuse.ch/sample/a2db3360b714512ff8273a95cbcf8664d97e1d7dd80c0d157a9ebf822f1bd727/) | Mirai | Botnet/IoT | **82.3** | 🔴 KRITISCH | – | – | ? |
| [3f07b43801f29e…](https://bazaar.abuse.ch/sample/3f07b43801f29e718eb9f8e5852528e6382c9a052fe9ea28bcfb2ba18e6974be/) | Mirai | Botnet/IoT | **82.3** | 🔴 KRITISCH | – | – | ? |
| [c7c136ab464fd4…](https://bazaar.abuse.ch/sample/c7c136ab464fd45419159a75ac629e51df7ee5eedbc126c0352cd552570b1eb5/) | Mirai | Botnet/IoT | **82.3** | 🔴 KRITISCH | – | – | ? |
| [14e457d0fffaad…](https://bazaar.abuse.ch/sample/14e457d0fffaad0221ace0d9bf9dec100f9290f5877acaf29613da99757e661a/) | Mirai | Botnet/IoT | **82.3** | 🔴 KRITISCH | – | – | ? |
| [1f1e5e9a78d0f3…](https://bazaar.abuse.ch/sample/1f1e5e9a78d0f3184f570d7f13b5906361734b0f6460eaad27032c5c8eb6a1cc/) | Mirai | Botnet/IoT | **82.3** | 🔴 KRITISCH | – | – | ? |
| [9ca9e45a127aba…](https://bazaar.abuse.ch/sample/9ca9e45a127aba2987639d2361934cbff5f1639c8d1dd07b31a17d11b4e90fd8/) | Mirai | Botnet/IoT | **82.3** | 🔴 KRITISCH | – | – | ? |
| [29b2fe965afaf2…](https://bazaar.abuse.ch/sample/29b2fe965afaf287e00b408f4f07926ec4a5f48fca1dacc074265189f4086b67/) | Mirai | Botnet/IoT | **82.3** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.0% Erkennungsrate (6862/8470 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.0% | 6862/8470 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.4% | 6559/8470 |
| 6 | Ad-Aware | 75.0% | 3/4 |
| 7 | Kaspersky | 74.8% | 6337/8469 |
| 8 | Google | 71.2% | 6032/8466 |
| 9 | Rising | 68.6% | 5812/8470 |
| 10 | Varist | 66.0% | 5589/8465 |
| 11 | Tencent | 65.0% | 5360/8244 |
| 12 | AVG | 64.7% | 5473/8465 |
| 13 | Avast | 64.6% | 5473/8466 |
| 14 | Tamiza | 64.0% | 112/175 |
| 15 | huorong | 61.1% | 5173/8461 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 92 | 91.1% |
| 🪟 Windows | 7 | 6.9% |
| 🍎 macOS | 1 | 1.0% |
| 🤖 Android | 1 | 1.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 98 | 97.0% |
| Trojanisierte Software | 2 | 2.0% |
| APK-Sideloading | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 78 | 77.2% |
| 2 | 🇳🇱 NL | 14 | 13.9% |
| 3 | 🇪🇸 ES | 3 | 3.0% |
| 4 | 🇧🇷 BR | 2 | 2.0% |
| 5 | 🇫🇷 FR | 2 | 2.0% |
| 6 | 🇺🇸 US | 1 | 1.0% |
| 7 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 62 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 60 |
| Lateral Movement | 60 |
| Impact | 1 |
| Command and Control | 1 |
| Collection | 1 |

<details><summary>c173fa079b79b4d04841… – Mirai | 🔴 KRITISCH 82.6/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>065a52ff613abee32cda… – Mirai | 🔴 KRITISCH 82.6/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>4539059a471ac70616ae… – Mirai | 🔴 KRITISCH 82.6/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>a2db3360b714512ff827… – Mirai | 🔴 KRITISCH 82.3/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>3f07b43801f29e718eb9… – Mirai | 🔴 KRITISCH 82.3/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [59c6986fb0f21f3c11de…](https://bazaar.abuse.ch/sample/59c6986fb0f21f3c11de2a1d057877579af1f1b160dc019453de4670400217dd/)

- **Familie:** T5
- **Erkannt von:** 1 von 74 Engines (1.4%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** ML:Linux/Generic.T5
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (1/74):**

| Engine | Erkannter Name |
|--------|----------------|
| Tamiza | `ML:Linux/Generic.T5` |

### [4fa53fc94c40c52d8999…](https://bazaar.abuse.ch/sample/4fa53fc94c40c52d8999a4ae880182b0689602b3bc24a446fd4c48ce173fd6cf/)

- **Familie:** Linux
- **Erkannt von:** 1 von 74 Engines (1.4%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** RiskTool.Linux.dxd
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (1/74):**

| Engine | Erkannter Name |
|--------|----------------|
| Jiangmin | `RiskTool.Linux.dxd` |

### [57ee5186d65ce658850c…](https://bazaar.abuse.ch/sample/57ee5186d65ce658850c478bf28df81e46cdb5eec15dcedf41cc4130eb419e76/)

- **Familie:** Mirai
- **Erkannt von:** 26 von 74 Engines (35.1%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** GenericRXIC-HQ!454B3190CD55
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (26/74):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:Mirai-DH [Trj]` |
| AhnLab-V3 | `Linux/MiraiDown.Exp` |
| Antiy-AVL | `Trojan[Downloader]/Linux.Mirai` |
| Avast | `ELF:Mirai-DH [Trj]` |
| Avast-Mobile | `ELF:MiraiDownloader-QZ [Drp]` |
| Avira | `TR/LINUX.Mirai.DH` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.DownLoader.517` |
| ESET-NOD32 | `Linux/TrojanDownloader.Mirai.FQ trojan` |
| F-Secure | `Trojan.TR/LINUX.Mirai.DH` |
| Google | `Detected` |
| Ikarus | `Linux.Trojan-Downloader.Mirai` |
| Kaspersky | `HEUR:Trojan-Downloader.Linux.Mirai.d` |
| Lionic | `Trojan.ELF.Mirai.4!c` |
| Microsoft 🛡️ | `Backdoor:Linux/Mirai.IK!MTB` |
| Rising | `Backdoor.Mirai/Linux!8.13285 (TFE:14:kZMWdHMpGMF)` |
| Sangfor | `Suspicious.Linux.Save.a` |
| Skyhigh | `GenericRXIC-HQ!454B3190CD55` |
| Sophos | `Mal/Generic-S` |
| Tamiza | `Trojan:Linux/TinyHttpStager.T3` |
| Tencent | `Trojan.Linux.Downloader.hacra` |
| TrellixENS | `GenericRXIC-HQ!454B3190CD55` |
| TrendMicro | `Possible_MIRAIDLOD.SMLBAT6` |
| TrendMicro-HouseCall | `Possible_MIRAIDLOD.SMLBAT6` |
| VirIT | `Linux.DownLoader.TX` |
| huorong | `TrojanDownloader/Linux.Shell.bx` |

### [93ef52eef6e78c673491…](https://bazaar.abuse.ch/sample/93ef52eef6e78c673491e3decdf35a93371a8fdbcfe95815980eef4a64e80440/) ⭐ **WOCHEN-SAMPLE**

- **Familie:** njrat
- **Erkannt von:** 59 von 74 Engines (79.7%)
- **Erkennungsqualität:** ✅ GUT ERKANNT
- **Häufigster Name:** Gen:Heur.MSIL.Krypt.!cdmip!.2
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Gen:Heur.MSIL.Krypt.!cdmip!.2`

**Erkennende Engines (59/74):**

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

- **elf** (87×)
- **Mirai** (60×)
- **Torii** (22×)
- **upx-dec** (14×)
- **upx** (13×)
- **exe** (6×)
- **sh** (5×)
- **remus** (2×)
- **fake-installer** (2×)
- **somatrelia** (2×)
- **CoinMiner** (1×)
- **xmrig** (1×)
- **dll** (1×)
- **claude** (1×)
- **korlink** (1×)

## Änderungen – 24h-Vergleich

- ↑ **Mirai** +38 (22→60)
- ↓ **unbekannt** -26 (63→37)
- neu: **RevStealer** (1)
- neu: **T5** (1)
- neu: **Linux** (1)
- weg: **Prometei** (war 6)
- weg: **Gafgyt** (war 2)

## Änderungen – 7d-Vergleich

- ↑ **Mirai** +29 (31→60)
- ↓ **unbekannt** -8 (45→37)
- neu: **RevStealer** (1)
- neu: **T5** (1)
- neu: **Linux** (1)
- weg: **VisionBot** (war 5)
- weg: **Prometei** (war 6)
- weg: **FunStealer** (war 3)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 1.273 MB |
| σ Dateigröße | 2.777 MB |
| Ø Risiko-Score | 66.6/100 |
| Ø Klassifikations-Konfidenz | 74.5% |
| Samples mit VT | 4/101 |
| Samples mit MITRE | 62/101 |
| Eindeutige Familien | 6 |
| Eindeutige Tags | 27 |
| Unbekannte Familien | 5 (5.0%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 19:37 | [079781f3165a…](https://bazaar.abuse.ch/sample/079781f3165a378b52d6bb58e43a8800f1d7a403a5c7d15e983346f0a6084b40/) | `sh` | unbekannt | 68.0 | – | – | 🇩🇪DE |
| 19:31 | [0caea2c94206…](https://bazaar.abuse.ch/sample/0caea2c942067c5d13e9cb62410a7d046c017c48319548d144f0926e314c8b9a/) | `exe` | unbekannt | 39.0 | – | – | 🌐ES |
| 19:30 | [c358b1cedf36…](https://bazaar.abuse.ch/sample/c358b1cedf3659344a9ec7910fb86a26fc54d8cc9f84f886bbdc0bea88f7a8ee/) | `exe` | unbekannt | 39.0 | – | – | 🌐ES |
| 19:29 | [b2bb1bf43e2b…](https://bazaar.abuse.ch/sample/b2bb1bf43e2bee4c0504f427cf8753eda39f91c90d30bd3c2be882a9a0681fdb/) | `macho` | unbekannt | 32.6 | – | – | 🇧🇷BR |
| 19:29 | [1732828415c3…](https://bazaar.abuse.ch/sample/1732828415c337b7ec9c5a1d07e1ceefced5612549c1cf8ff72482cf53aebb8b/) | `exe` | unbekannt | 82.1 | – | – | 🇧🇷BR |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 25.12.2026 19:38 UTC*