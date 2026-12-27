# MalwareBazaar – 27.12.2026 23:33 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `93ef52eef6e78c673491…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **39** |
| Höchster Score | **87.1/100** – 87f5946aa7136874… |
| Häufigste Familie | **unbekannt** (63x) |
| Häufigster Typ | **elf** (81x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 5 Samples |
| MITRE gemappt | 34 Samples |
| Ø Dateigröße | 2.33 MB (σ=3.52) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 81 | 80.2%  ████████████████ |
| `sh` | 13 | 12.9%  ██ |
| `exe` | 3 | 3.0%   |
| `zip` | 2 | 2.0%   |
| `jar` | 2 | 2.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 63 | 62.4% |
| 2 | Mirai | 33 | 32.7% |
| 3 | SilentNet | 2 | 2.0% |
| 4 | Shell | 1 | 1.0% |
| 5 | Agent | 1 | 1.0% |
| 6 | njrat | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Linux-Malware | 47 | 46.5% | 45% |
| Botnet/IoT | 33 | 32.7% | 95% |
| Andere / Unbekannt | 12 | 11.9% | 20% |
| Infostealer | 4 | 4.0% | 75% |
| Windows-Malware | 2 | 2.0% | 35% |
| Trojaner | 2 | 2.0% | 65% |
| RAT | 1 | 1.0% | 95% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 39 | 38.6% |
| 🟠 HOCH | 2 | 2.0% |
| 🟡 MITTEL | 48 | 47.5% |
| 🟢 NIEDRIG | 12 | 11.9% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [87f5946aa71368…](https://bazaar.abuse.ch/sample/87f5946aa7136874953c41a29592fafe2379a3a99ff35fb6735c3ae90d08705f/) | Mirai | Botnet/IoT | **87.1** | 🔴 KRITISCH | 0.0% | ⚠️ KAUM ERKANNT | ? |
| [d30ae6033c7cfc…](https://bazaar.abuse.ch/sample/d30ae6033c7cfcbc804012641259a65c022aa61b5da17ae87fab3c0548e71df6/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [92532ca9e2ea4c…](https://bazaar.abuse.ch/sample/92532ca9e2ea4c8293499e860add6ec9eaa119551dde3c13fbbd9f5606942a62/) | Mirai | Botnet/IoT | **84.1** | 🔴 KRITISCH | – | – | ? |
| [c03efc44b5af11…](https://bazaar.abuse.ch/sample/c03efc44b5af110ae43a3b6a7488bcfb92e48608c8fb584a4f42c121afcd2024/) | Mirai | Botnet/IoT | **83.4** | 🔴 KRITISCH | – | – | ? |
| [5b47641ec11c1d…](https://bazaar.abuse.ch/sample/5b47641ec11c1d845fe5cffc98a8b688971fb11250f70001f7227ac832ad7d31/) | Mirai | Botnet/IoT | **83.4** | 🔴 KRITISCH | – | – | ? |
| [c8438e4fde1934…](https://bazaar.abuse.ch/sample/c8438e4fde1934e61c88311633f00949ff645d5c04cdb8671fa3d78164d2f307/) | Mirai | Botnet/IoT | **83.3** | 🔴 KRITISCH | – | – | ? |
| [63b9ab22d14cbb…](https://bazaar.abuse.ch/sample/63b9ab22d14cbbace83fab87d81317ea8a9862896701b749abcc0ecbd8d73991/) | Mirai | Botnet/IoT | **83.3** | 🔴 KRITISCH | – | – | ? |
| [e50bb8e512fa10…](https://bazaar.abuse.ch/sample/e50bb8e512fa10032b9c359d0fd8806706a6013a3356d45b8d4327224b3ff27d/) | Mirai | Botnet/IoT | **83.2** | 🔴 KRITISCH | – | – | ? |
| [c337425ae7374c…](https://bazaar.abuse.ch/sample/c337425ae7374c76391bd1bc17ded2a7ec7d73e393bc749e41574a50c238386b/) | Mirai | Botnet/IoT | **83.2** | 🔴 KRITISCH | – | – | ? |
| [2db205a8dad08d…](https://bazaar.abuse.ch/sample/2db205a8dad08dedb9d7123466e94cdbe0afb1dcd2497d310efdcb83d25db2c8/) | Mirai | Botnet/IoT | **83.2** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.0% Erkennungsrate (6891/8507 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.0% | 6891/8507 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.4% | 6585/8507 |
| 6 | Ad-Aware | 75.0% | 3/4 |
| 7 | Kaspersky | 74.8% | 6361/8506 |
| 8 | Google | 71.3% | 6061/8503 |
| 9 | Rising | 68.6% | 5835/8507 |
| 10 | Tamiza | 67.5% | 143/212 |
| 11 | Varist | 66.0% | 5609/8502 |
| 12 | Tencent | 65.0% | 5382/8281 |
| 13 | Avast | 64.7% | 5500/8503 |
| 14 | AVG | 64.7% | 5500/8502 |
| 15 | huorong | 61.2% | 5197/8498 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 94 | 93.1% |
| 🪟 Windows | 3 | 3.0% |
| 📦 Archiv | 2 | 2.0% |
| ❓ Unbekannt | 2 | 2.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 101 | 100.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 36 | 35.6% |
| 2 | 🌐 MY | 23 | 22.8% |
| 3 | 🇳🇱 NL | 17 | 16.8% |
| 4 | 🇺🇸 US | 14 | 13.9% |
| 5 | 🇫🇷 FR | 4 | 4.0% |
| 6 | 🇨🇿 CZ | 3 | 3.0% |
| 7 | 🌐 CL | 2 | 2.0% |
| 8 | 🇪🇸 ES | 1 | 1.0% |
| 9 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 34 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 33 |
| Lateral Movement | 33 |
| Command and Control | 1 |
| Collection | 1 |

<details><summary>87f5946aa7136874953c… – Mirai | 🔴 KRITISCH 87.1/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>d30ae6033c7cfcbc8040… – Mirai | 🔴 KRITISCH 84.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>92532ca9e2ea4c829349… – Mirai | 🔴 KRITISCH 84.1/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>c03efc44b5af110ae43a… – Mirai | 🔴 KRITISCH 83.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>5b47641ec11c1d845fe5… – Mirai | 🔴 KRITISCH 83.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [e1d5789c301becb66520…](https://bazaar.abuse.ch/sample/e1d5789c301becb66520b65e19f00a5db644976c669ba38adbde6052cfcffbb1/)

- **Familie:** unbekannt
- **Erkannt von:** 0 von 1 Engines (0.0%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** –
- **VT-Reputation:** 0
- **Microsoft Defender:** ? (nicht in diesem VT-Scan)

### [4178f2391584bdfa2edc…](https://bazaar.abuse.ch/sample/4178f2391584bdfa2edcd920bc255037d1865367a21d3b93b3c96c081d7f260f/)

- **Familie:** Shell
- **Erkannt von:** 4 von 74 Engines (5.4%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** HEUR:Trojan-Downloader.Shell.Agent.bc
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (4/74):**

| Engine | Erkannter Name |
|--------|----------------|
| Google | `Detected` |
| Kaspersky | `HEUR:Trojan-Downloader.Shell.Agent.bc` |
| Tamiza | `Trojan:Script/MaliciousUrl.T5` |
| Varist | `Unix/Agent.AFS` |

### [87f5946aa7136874953c…](https://bazaar.abuse.ch/sample/87f5946aa7136874953c41a29592fafe2379a3a99ff35fb6735c3ae90d08705f/)

- **Familie:** Mirai
- **Erkannt von:** 0 von 1 Engines (0.0%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** –
- **VT-Reputation:** -11
- **Microsoft Defender:** ? (nicht in diesem VT-Scan)

### [e61b70c205716bd382a9…](https://bazaar.abuse.ch/sample/e61b70c205716bd382a9d112c38a83b76530b1c09eb6f4f0abd115f8b5b47a4e/)

- **Familie:** Agent
- **Erkannt von:** 7 von 74 Engines (9.5%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** Linux/DDoS.Agent.LX trojan
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (7/74):**

| Engine | Erkannter Name |
|--------|----------------|
| DrWeb | `Linux.BackDoor.Vision.161` |
| ESET-NOD32 | `Linux/DDoS.Agent.LX trojan` |
| Kaspersky | `HEUR:Trojan.Linux.Agent.zb` |
| Microsoft 🛡️ | `Trojan:Script/Wacatac.B!ml` |
| Rising | `Backdoor.Mirai/Linux!1.14E0C (CLASSIC)` |
| Tamiza | `Trojan:Linux/IotBotnet.T3` |
| huorong | `Trojan/Linux.Mirai.kx` |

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
| Kingsoft | `MSIL.Trojan-Spy.KeyLogger.gen` |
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
| ViRobot | `Trojan.Win.Z.Bladabindi.21504.EIT` |
| VirIT | `Trojan.Win32.MSIL_Heur.A` |
| Webroot | `W32.Malware.gen` |
| Zillya | `Trojan.Bladabindi.Win32.194814` |
| ZoneAlarm | `Troj/MSIL-TMU` |
| alibabacloud | `Trojan:MSIL/Bladabindi.HTZ2XJC` |
| huorong | `Trojan/MSIL.Agent.q` |


## Top Tags

- **elf** (81×)
- **honeypot** (35×)
- **Mirai** (30×)
- **upx** (23×)
- **upx-dec** (21×)
- **x86_64** (12×)
- **Kinsing** (10×)
- **linuxnet** (7×)
- **Torii** (3×)
- **chrome-extension** (2×)
- **infostealer** (2×)
- **roblox** (2×)
- **zip** (2×)
- **exe** (2×)
- **Hajime** (2×)

## Änderungen – 24h-Vergleich

- ↑ **unbekannt** +5 (58→63)
- ↑ **Mirai** +12 (21→33)
- neu: **SilentNet** (2)
- neu: **Shell** (1)
- neu: **Agent** (1)
- weg: **Snowlight** (war 7)
- weg: **Prometei** (war 3)
- weg: **CoinMiner** (war 2)

## Änderungen – 7d-Vergleich

- ↑ **unbekannt** +17 (46→63)
- ↓ **Mirai** -2 (35→33)
- neu: **SilentNet** (2)
- neu: **Shell** (1)
- neu: **Agent** (1)
- weg: **Prometei** (war 5)
- weg: **FunStealer** (war 3)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 2.331 MB |
| σ Dateigröße | 3.521 MB |
| Ø Risiko-Score | 57.1/100 |
| Ø Klassifikations-Konfidenz | 60.2% |
| Samples mit VT | 5/101 |
| Samples mit MITRE | 34/101 |
| Eindeutige Familien | 6 |
| Eindeutige Tags | 24 |
| Unbekannte Familien | 12 (11.9%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 23:28 | [97b5f5ce4702…](https://bazaar.abuse.ch/sample/97b5f5ce47020cbb5ed22fae437e842df8988abf153573d7c09c6d110441b7c5/) | `elf` | unbekannt | 43.3 | – | – | 🇳🇱NL |
| 23:27 | [e1d5789c301b…](https://bazaar.abuse.ch/sample/e1d5789c301becb66520b65e19f00a5db644976c669ba38adbde6052cfcffbb1/) | `elf` | unbekannt | 58.9 | 0.0% | ⚠️ KAUM ERKANNT | 🌐MY |
| 23:23 | [74c6bd455b6a…](https://bazaar.abuse.ch/sample/74c6bd455b6af742e517d6266d1f4187005075ab4995fa597e7255de92f874a3/) | `elf` | unbekannt | 43.2 | – | – | 🇳🇱NL |
| 23:22 | [d30ae6033c7c…](https://bazaar.abuse.ch/sample/d30ae6033c7cfcbc804012641259a65c022aa61b5da17ae87fab3c0548e71df6/) | `elf` | Mirai | 84.4 | – | – | 🇩🇪DE |
| 23:22 | [84a2bf8b81b9…](https://bazaar.abuse.ch/sample/84a2bf8b81b9ca5fadc7b3ba36bd658e7495fc008417e5a7666cdf92309908b5/) | `elf` | unbekannt | 43.2 | – | – | 🌐MY |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 27.12.2026 23:33 UTC*