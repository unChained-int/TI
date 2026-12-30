# MalwareBazaar – 30.12.2026 20:37 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `0cedfa83d196e95c42e7…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **100** |
| Kritisch (≥75) | **69** |
| Höchster Score | **89.8/100** – db6163e030a689c0… |
| Häufigste Familie | **Mirai** (57x) |
| Häufigster Typ | **elf** (89x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 2 Samples |
| MITRE gemappt | 64 Samples |
| Ø Dateigröße | 1.18 MB (σ=3.75) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 89 | 89.0%  █████████████████ |
| `exe` | 5 | 5.0%  █ |
| `apk` | 4 | 4.0%   |
| `sh` | 2 | 2.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | Mirai | 57 | 57.0% |
| 2 | unbekannt | 33 | 33.0% |
| 3 | Prometei | 5 | 5.0% |
| 4 | Hajime | 2 | 2.0% |
| 5 | njrat | 1 | 1.0% |
| 6 | RevStealer | 1 | 1.0% |
| 7 | Gafgyt | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Botnet/IoT | 62 | 62.0% | 94% |
| Linux-Malware | 27 | 27.0% | 45% |
| RAT | 6 | 6.0% | 78% |
| Windows-Malware | 2 | 2.0% | 35% |
| Andere / Unbekannt | 2 | 2.0% | 20% |
| Infostealer | 1 | 1.0% | 75% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 69 | 69.0% |
| 🟠 HOCH | 0 | 0.0% |
| 🟡 MITTEL | 29 | 29.0% |
| 🟢 NIEDRIG | 2 | 2.0% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [db6163e030a689…](https://bazaar.abuse.ch/sample/db6163e030a689c0881d1dfe505394e602677744a2162e21099650be28bc2a75/) | njrat | RAT | **89.8** | 🔴 KRITISCH | – | – | ? |
| [d48939f6f2bb62…](https://bazaar.abuse.ch/sample/d48939f6f2bb628f548f1dcebd26a75fb9b6f0b642e6d974fa146ad1759d00e4/) | Mirai | Botnet/IoT | **88.2** | 🔴 KRITISCH | 0.0% | ⚠️ KAUM ERKANNT | ? |
| [814622426adfa6…](https://bazaar.abuse.ch/sample/814622426adfa694a60d4421426339927cbb829b037958ae1b5a4da1acbcf487/) | Mirai | Botnet/IoT | **84.5** | 🔴 KRITISCH | – | – | ? |
| [22791d387bfe59…](https://bazaar.abuse.ch/sample/22791d387bfe59e6f88063ba8ca37fbc8bacbb02a401adc4d13d1d09dbf766b0/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [b4abadb8883ea1…](https://bazaar.abuse.ch/sample/b4abadb8883ea19ae36cf7cb652df32d9c7f283a14d9a6c063544dc828d2ba26/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [9cc912296f9230…](https://bazaar.abuse.ch/sample/9cc912296f923056117c62495b25e8c9b94a97be4775c59dd79f30184a3f5e2c/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [483f651cdd0e22…](https://bazaar.abuse.ch/sample/483f651cdd0e2200cb3d3a042f16de4fca604935d7251119c192b8e2c2fdfba4/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [452e7ac045fc34…](https://bazaar.abuse.ch/sample/452e7ac045fc34b4eca39028e834577237e103cb16d3b1ea4793287e019d6602/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [3443ece8ecc2ed…](https://bazaar.abuse.ch/sample/3443ece8ecc2ed46d8038aa200aaa6114858f6f6b5428c0273d48b8973188ce2/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [9974f68cca6ddf…](https://bazaar.abuse.ch/sample/9974f68cca6ddff1fa7315dea07b6bec10e6f3aefa5525c358b0904e03376a70/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.0% Erkennungsrate (6917/8544 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.0% | 6917/8544 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.4% | 6609/8544 |
| 6 | Ad-Aware | 75.0% | 3/4 |
| 7 | Kaspersky | 74.7% | 6380/8543 |
| 8 | Google | 71.3% | 6086/8540 |
| 9 | Rising | 68.6% | 5857/8544 |
| 10 | Tamiza | 68.3% | 168/246 |
| 11 | Varist | 65.9% | 5629/8539 |
| 12 | Tencent | 64.9% | 5401/8318 |
| 13 | Avast | 64.6% | 5520/8540 |
| 14 | AVG | 64.6% | 5520/8539 |
| 15 | huorong | 61.1% | 5219/8535 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 91 | 91.0% |
| 🪟 Windows | 5 | 5.0% |
| 🤖 Android | 4 | 4.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 96 | 96.0% |
| APK-Sideloading | 4 | 4.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 63 | 63.0% |
| 2 | 🇳🇱 NL | 13 | 13.0% |
| 3 | 🇫🇷 FR | 11 | 11.0% |
| 4 | 🇺🇸 US | 7 | 7.0% |
| 5 | 🌐 IE | 4 | 4.0% |
| 6 | 🇭🇺 HU | 2 | 2.0% |

## MITRE ATT&CK

> 64 von 100 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 62 |
| Lateral Movement | 62 |
| Command and Control | 2 |
| Collection | 2 |

<details><summary>db6163e030a689c0881d… – njrat | 🔴 KRITISCH 89.8/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>d48939f6f2bb628f548f… – Mirai | 🔴 KRITISCH 88.2/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>814622426adfa694a60d… – Mirai | 🔴 KRITISCH 84.5/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>22791d387bfe59e6f880… – Mirai | 🔴 KRITISCH 84.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>b4abadb8883ea19ae36c… – Mirai | 🔴 KRITISCH 84.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [0cedfa83d196e95c42e7…](https://bazaar.abuse.ch/sample/0cedfa83d196e95c42e73855e847d3f890937b06690ebaee3ea26c7c65b05c1c/) ⭐ **WOCHEN-SAMPLE**

- **Familie:** RevStealer
- **Erkannt von:** 19 von 74 Engines (25.7%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Win64:MalwareX-gen [Misc]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (19/74):**

| Engine | Erkannter Name |
|--------|----------------|
| APEX | `Malicious` |
| AVG | `Win64:MalwareX-gen [Misc]` |
| AhnLab-V3 | `Packed/Win.MalwareX-gen.R815690` |
| Avast | `Win64:MalwareX-gen [Misc]` |
| Avira | `TR/W64.Agent` |
| Bkav | `W32.Malware.5B97FC28` |
| CrowdStrike | `win/malicious_confidence_90% (D)` |
| Cylance | `Unsafe` |
| Cynet | `Malicious (score: 99)` |
| ESET-NOD32 | `Win64/Packed.VMProtect.AC suspicious application` |
| Elastic | `malicious (high confidence)` |
| F-Secure | `Trojan.TR/W64.Agent` |
| Google | `Detected` |
| Ikarus | `Trojan-Spy.Win64.Agent` |
| Malwarebytes | `VMProtect.Trojan.MalPack.DDS` |
| Rising | `Trojan.Convagent!8.12323 (TFE:5:SZGnL9YSXyM)` |
| SentinelOne | `Static AI - Suspicious PE` |
| Symantec | `ML.Attribute.HighConfidence` |
| Tamiza | `ML:Win64/Generic.T5` |

### [d48939f6f2bb628f548f…](https://bazaar.abuse.ch/sample/d48939f6f2bb628f548f1dcebd26a75fb9b6f0b642e6d974fa146ad1759d00e4/)

- **Familie:** Mirai
- **Erkannt von:** 0 von 1 Engines (0.0%)
- **Erkennungsqualität:** ⚠️ KAUM ERKANNT
- **Häufigster Name:** –
- **VT-Reputation:** -11
- **Microsoft Defender:** ? (nicht in diesem VT-Scan)


## Top Tags

- **elf** (89×)
- **Mirai** (38×)
- **Torii** (36×)
- **mirai** (22×)
- **censys** (15×)
- **upx-dec** (11×)
- **upx** (11×)
- **exe** (5×)
- **Prometei** (5×)
- **Gafgyt** (5×)
- **apk** (4×)
- **GhostBatRAT** (4×)
- **signed** (4×)
- **TAJAPPS** (4×)
- **njrat** (2×)

## Änderungen – 24h-Vergleich

- ↑ **Mirai** +22 (35→57)
- ↓ **unbekannt** -21 (54→33)
- ↑ **Prometei** +2 (3→5)
- neu: **Hajime** (2)
- ↓ **njrat** -1 (2→1)
- neu: **RevStealer** (1)
- neu: **Gafgyt** (1)
- weg: **Snowlight** (war 2)

## Änderungen – 7d-Vergleich

- ↑ **Mirai** +22 (35→57)
- ↓ **unbekannt** -18 (51→33)
- ↑ **Prometei** +1 (4→5)
- neu: **Hajime** (2)
- ↓ **njrat** -1 (2→1)
- neu: **RevStealer** (1)
- weg: **Snowlight** (war 2)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 1.176 MB |
| σ Dateigröße | 3.753 MB |
| Ø Risiko-Score | 70.8/100 |
| Ø Klassifikations-Konfidenz | 76.8% |
| Samples mit VT | 2/100 |
| Samples mit MITRE | 64/100 |
| Eindeutige Familien | 7 |
| Eindeutige Tags | 23 |
| Unbekannte Familien | 2 (2.0%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 20:35 | [170df2041448…](https://bazaar.abuse.ch/sample/170df2041448f9f6471cac168d94e868eae19bcb80884962607622dc162ff57e/) | `elf` | unbekannt | 43.4 | – | – | 🇳🇱NL |
| 20:35 | [c60e291bcc96…](https://bazaar.abuse.ch/sample/c60e291bcc967f58135254f3e0712b0f72d45be3ea2c5137059467354e1148f2/) | `exe` | unbekannt | 81.3 | – | – | 🇳🇱NL |
| 20:35 | [62b45f9b8825…](https://bazaar.abuse.ch/sample/62b45f9b882598a44a5e1cc7bf5ab23f4a22fad9062cadd2417128833e14eed8/) | `elf` | unbekannt | 43.3 | – | – | 🇩🇪DE |
| 20:35 | [db6163e030a6…](https://bazaar.abuse.ch/sample/db6163e030a689c0881d1dfe505394e602677744a2162e21099650be28bc2a75/) | `exe` | njrat | 89.8 | – | – | 🇳🇱NL |
| 20:34 | [814622426adf…](https://bazaar.abuse.ch/sample/814622426adfa694a60d4421426339927cbb829b037958ae1b5a4da1acbcf487/) | `elf` | Mirai | 84.5 | – | – | 🇩🇪DE |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 30.12.2026 20:37 UTC*