# MalwareBazaar – 17.12.2026 05:05 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `9052573ef6bc5a1d9b49…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **24** |
| Höchster Score | **85.6/100** – c7033dd96f1657ef… |
| Häufigste Familie | **unbekannt** (34x) |
| Häufigster Typ | **elf** (84x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 5 Samples |
| MITRE gemappt | 21 Samples |
| Ø Dateigröße | 3.56 MB (σ=11.70) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 84 | 83.2%  ████████████████ |
| `exe` | 10 | 9.9%  █ |
| `sh` | 5 | 5.0%   |
| `zip` | 1 | 1.0%   |
| `ps1` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 34 | 33.7% |
| 2 | VisionBot | 33 | 32.7% |
| 3 | Mirai | 19 | 18.8% |
| 4 | Prometei | 7 | 6.9% |
| 5 | DDoSAgent | 4 | 4.0% |
| 6 | VShell | 1 | 1.0% |
| 7 | T3 | 1 | 1.0% |
| 8 | Trojan | 1 | 1.0% |
| 9 | Tofsee | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Linux-Malware | 61 | 60.4% | 45% |
| Botnet/IoT | 23 | 22.8% | 92% |
| Trojaner | 4 | 4.0% | 65% |
| Windows-Malware | 3 | 3.0% | 35% |
| Andere / Unbekannt | 3 | 3.0% | 20% |
| Loader | 3 | 3.0% | 75% |
| Cryptominer | 2 | 2.0% | 75% |
| RAT | 2 | 2.0% | 75% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 24 | 23.8% |
| 🟠 HOCH | 10 | 9.9% |
| 🟡 MITTEL | 64 | 63.4% |
| 🟢 NIEDRIG | 3 | 3.0% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [c7033dd96f1657…](https://bazaar.abuse.ch/sample/c7033dd96f1657efd59b1f035faddd6309e1f111c173b0b1c57f83e4758e111c/) | Mirai | Botnet/IoT | **85.6** | 🔴 KRITISCH | 1.4% | ⚠️ KAUM ERKANNT | ✗ |
| [a56324ee63e114…](https://bazaar.abuse.ch/sample/a56324ee63e11478ed79f6534e4d47347fe09cb96f93b076713afe0e87f4baba/) | Mirai | Botnet/IoT | **83.7** | 🔴 KRITISCH | – | – | ? |
| [0799e1d600b18f…](https://bazaar.abuse.ch/sample/0799e1d600b18f9a67e04fcba6d8520efe9b4ff2d5b57ede0847fdb75cf42fe4/) | Mirai | Botnet/IoT | **83.5** | 🔴 KRITISCH | – | – | ? |
| [6ea3bb1e569478…](https://bazaar.abuse.ch/sample/6ea3bb1e5694786d9f94e505b4fae3c8f3a6c38a13efb610e5b200dfe31258ed/) | Mirai | Botnet/IoT | **83.3** | 🔴 KRITISCH | – | – | ? |
| [5b80f4ccb7cd30…](https://bazaar.abuse.ch/sample/5b80f4ccb7cd3057e0a922716a38f51aa6f83d50063c5d5b59d60a2b80456af8/) | Mirai | Botnet/IoT | **82.5** | 🔴 KRITISCH | – | – | ? |
| [6e117567e4a478…](https://bazaar.abuse.ch/sample/6e117567e4a4781237570583f548ab348b0e84e1e9395d92bf69fb65577c77d1/) | T3 | Trojaner | **82.3** | 🔴 KRITISCH | 1.4% | ⚠️ KAUM ERKANNT | ✗ |
| [51f8d367d4089d…](https://bazaar.abuse.ch/sample/51f8d367d4089d08e72d0ac1129f1d0295558aa4e0bbab452138cfd2b9a0561d/) | Mirai | Botnet/IoT | **81.9** | 🔴 KRITISCH | – | – | ? |
| [661a283ade588d…](https://bazaar.abuse.ch/sample/661a283ade588de76a0b2a9449d9d3c9893d0668936121404f474885253eb556/) | Mirai | Botnet/IoT | **81.8** | 🔴 KRITISCH | – | – | ? |
| [5ef26356dc93db…](https://bazaar.abuse.ch/sample/5ef26356dc93db3d87b89be67cf5ba50817ef22d85b71d558b58a6bad6a5c31e/) | Mirai | Botnet/IoT | **81.8** | 🔴 KRITISCH | – | – | ? |
| [565e950045097b…](https://bazaar.abuse.ch/sample/565e950045097b26ad6058b1f180dfe54ae2e1e3cce026310e52adc3d5454e07/) | Mirai | Botnet/IoT | **81.7** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.1% Erkennungsrate (6757/8336 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.1% | 6757/8336 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.5% | 6457/8336 |
| 6 | Kaspersky | 75.2% | 6272/8335 |
| 7 | Ad-Aware | 75.0% | 3/4 |
| 8 | Google | 71.2% | 5934/8332 |
| 9 | Rising | 68.6% | 5715/8336 |
| 10 | Varist | 66.1% | 5503/8331 |
| 11 | Tencent | 65.3% | 5293/8110 |
| 12 | Avast | 64.8% | 5396/8332 |
| 13 | AVG | 64.8% | 5396/8331 |
| 14 | huorong | 61.2% | 5099/8327 |
| 15 | McAfeeD | 61.0% | 5081/8328 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 91 | 90.1% |
| 🪟 Windows | 9 | 8.9% |
| 📦 Archiv | 1 | 1.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 96 | 95.0% |
| MaaS-Loader | 3 | 3.0% |
| C2 / Nachladen | 2 | 2.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 66 | 65.3% |
| 2 | 🇳🇱 NL | 11 | 10.9% |
| 3 | 🇫🇷 FR | 10 | 9.9% |
| 4 | 🇺🇸 US | 10 | 9.9% |
| 5 | 🇨🇦 CA | 2 | 2.0% |
| 6 | 🇸🇪 SE | 1 | 1.0% |
| 7 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 21 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 19 |
| Lateral Movement | 19 |
| Impact | 2 |

<details><summary>c7033dd96f1657efd59b… – Mirai | 🔴 KRITISCH 85.6/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>a56324ee63e11478ed79… – Mirai | 🔴 KRITISCH 83.7/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>0799e1d600b18f9a67e0… – Mirai | 🔴 KRITISCH 83.5/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>6ea3bb1e5694786d9f94… – Mirai | 🔴 KRITISCH 83.3/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>5b80f4ccb7cd3057e0a9… – Mirai | 🔴 KRITISCH 82.5/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [6e117567e4a478123757…](https://bazaar.abuse.ch/sample/6e117567e4a4781237570583f548ab348b0e84e1e9395d92bf69fb65577c77d1/)

- **Familie:** T3
- **Erkannt von:** 1 von 73 Engines (1.4%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** Trojan:Linux/IotBotnet.T3
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (1/73):**

| Engine | Erkannter Name |
|--------|----------------|
| Tamiza | `Trojan:Linux/IotBotnet.T3` |

### [c7033dd96f1657efd59b…](https://bazaar.abuse.ch/sample/c7033dd96f1657efd59b1f035faddd6309e1f111c173b0b1c57f83e4758e111c/)

- **Familie:** Mirai
- **Erkannt von:** 1 von 73 Engines (1.4%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** Trojan:SH/IotBotnetDropper.T3
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (1/73):**

| Engine | Erkannter Name |
|--------|----------------|
| Tamiza | `Trojan:SH/IotBotnetDropper.T3` |

### [d45d149a10ae0017c30a…](https://bazaar.abuse.ch/sample/d45d149a10ae0017c30aa38c9b8a6ad2e88e5faf7d305525ab17ec9dc09bc3ea/)

- **Familie:** VisionBot
- **Erkannt von:** 7 von 73 Engines (9.6%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** Linux/DDoS.Agent.JR trojan
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (7/73):**

| Engine | Erkannter Name |
|--------|----------------|
| DrWeb | `Linux.BackDoor.Vision.161` |
| ESET-NOD32 | `Linux/DDoS.Agent.JR trojan` |
| Kaspersky | `HEUR:Trojan.Linux.Agent.zb` |
| Microsoft 🛡️ | `Trojan:Script/Wacatac.B!ml` |
| Rising | `Backdoor.Mirai/Linux!1.14E0C (CLASSIC)` |
| Tamiza | `Trojan:Linux/IotBotnet.T3` |
| huorong | `Trojan/Linux.Mirai.kx` |

### [a67965499423c1ae65fd…](https://bazaar.abuse.ch/sample/a67965499423c1ae65fdc13960bc1cb851376a6ed1c97ad3cee5f9d606e1b46c/)

- **Familie:** Trojan
- **Erkannt von:** 21 von 73 Engines (28.8%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Generic.Trojan.Downloader.5286.E73E58A1
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Generic.Trojan.Downloader.5286.E73E58A1`

**Erkennende Engines (21/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Generic.Trojan.Downloader.5286.E73E58A1` |
| AVG | `BV:Agent-CHM [Drp]` |
| Arcabit | `Generic.Trojan.Downloader.5286.E73E58A1` |
| Avast | `BV:Agent-CHM [Drp]` |
| BitDefender 🛡️ | `Generic.Trojan.Downloader.5286.E73E58A1` |
| CTX | `script.trojan.generic` |
| DrWeb | `Linux.DownLoader.2684` |
| ESET-NOD32 | `Linux/TrojanDownloader.SH.FWH trojan` |
| Emsisoft | `Generic.Trojan.Downloader.5286.E73E58A1 (B)` |
| Fortinet | `BASH/Dloader.FWH!tr` |
| GData | `Generic.Trojan.Downloader.5286.E73E58A1` |
| Google | `Detected` |
| Ikarus | `Trojan-Downloader.Linux.Sh` |
| Kaspersky | `HEUR:Trojan-Downloader.Shell.Agent.bc` |
| MicroWorld-eScan | `Generic.Trojan.Downloader.5286.E73E58A1` |
| Microsoft 🛡️ | `Trojan:Linux/ShellAgent.AA!MTB` |
| Tamiza | `Trojan:SH/IotBotnetDropper.T3` |
| TrellixENS | `Linux/Downloader.nt` |
| VIPRE | `Generic.Trojan.Downloader.5286.E73E58A1` |
| Varist | `Unix/Agent.ADZ` |
| huorong | `TrojanDownloader/Linux.Shell.fh` |

### [9052573ef6bc5a1d9b49…](https://bazaar.abuse.ch/sample/9052573ef6bc5a1d9b490ba350e6cc778e4b8e82507745437d68ce11fa237fba/) ⭐ **WOCHEN-SAMPLE**

- **Familie:** Tofsee
- **Erkannt von:** 11 von 73 Engines (15.1%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** malicious (high confidence)
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (11/73):**

| Engine | Erkannter Name |
|--------|----------------|
| APEX | `Malicious` |
| CrowdStrike | `win/malicious_confidence_60% (W)` |
| DeepInstinct | `MALICIOUS` |
| ESET-NOD32 | `Generik.NCOIXEB trojan` |
| Elastic | `malicious (high confidence)` |
| GData | `Win32.Trojan.Agent.USJKU2` |
| Ikarus | `Trojan.SuspectCRC` |
| Rising | `Trojan.Undefined!8.1327C (CLOUD)` |
| Sangfor | `Trojan.Win32.Agent.Vxr9` |
| Sophos | `Mal/Generic-S` |
| alibabacloud | `Trojan:Win/Generik.NWXA!PC` |


## Top Tags

- **elf** (78×)
- **VisionBot** (31×)
- **Mirai** (19×)
- **upx** (11×)
- **Torii** (10×)
- **upx-dec** (10×)
- **exe** (9×)
- **Prometei** (7×)
- **protokol-client** (5×)
- **nemesiis** (5×)
- **sh** (5×)
- **DDoSAgent** (4×)
- **cowrie** (3×)
- **honeypot** (3×)
- **paladin-loader** (3×)

## Änderungen – 24h-Vergleich

- ↓ **unbekannt** -46 (80→34)
- ↑ **VisionBot** +21 (12→33)
- ↑ **Mirai** +15 (4→19)
- ↑ **Prometei** +6 (1→7)
- neu: **DDoSAgent** (4)
- neu: **VShell** (1)
- neu: **T3** (1)
- neu: **Trojan** (1)
- weg: **RemusStealer** (war 2)

## Änderungen – 7d-Vergleich

- ↓ **unbekannt** -13 (47→34)
- ↑ **VisionBot** +24 (9→33)
- ↓ **Mirai** -12 (31→19)
- ↑ **Prometei** +2 (5→7)
- neu: **DDoSAgent** (4)
- neu: **VShell** (1)
- neu: **T3** (1)
- neu: **Trojan** (1)
- neu: **Tofsee** (1)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 3.559 MB |
| σ Dateigröße | 11.695 MB |
| Ø Risiko-Score | 53.0/100 |
| Ø Klassifikations-Konfidenz | 57.4% |
| Samples mit VT | 5/101 |
| Samples mit MITRE | 21/101 |
| Eindeutige Familien | 9 |
| Eindeutige Tags | 36 |
| Unbekannte Familien | 3 (3.0%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 04:35 | [83d558305089…](https://bazaar.abuse.ch/sample/83d5583050897137be57444688607c25c3a340ad40851a75578e468321be4056/) | `exe` | VShell | 38.7 | – | – | 🇳🇱NL |
| 04:09 | [a56324ee63e1…](https://bazaar.abuse.ch/sample/a56324ee63e11478ed79f6534e4d47347fe09cb96f93b076713afe0e87f4baba/) | `elf` | Mirai | 83.7 | – | – | 🇩🇪DE |
| 04:06 | [bcf3aac1371c…](https://bazaar.abuse.ch/sample/bcf3aac1371c9423c6d1f6ba63da789f7aba5dca6fd4ef9df86b8ab5ffaeedab/) | `zip` | unbekannt | 31.9 | – | – | 🇩🇪DE |
| 03:54 | [0799e1d600b1…](https://bazaar.abuse.ch/sample/0799e1d600b18f9a67e04fcba6d8520efe9b4ff2d5b57ede0847fdb75cf42fe4/) | `elf` | Mirai | 83.5 | – | – | 🇩🇪DE |
| 03:42 | [f65ff7f9a35c…](https://bazaar.abuse.ch/sample/f65ff7f9a35cd054ed86bbc4df97cfe7802c448349016008a0c213ef918ff52e/) | `elf` | unbekannt | 42.1 | – | – | 🇫🇷FR |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 17.12.2026 05:05 UTC*