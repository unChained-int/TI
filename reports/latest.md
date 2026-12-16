# MalwareBazaar – 16.12.2026 15:10 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `9052573ef6bc5a1d9b49…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **100** |
| Kritisch (≥75) | **76** |
| Höchster Score | **82.2/100** – dee3f579f77dd31d… |
| Häufigste Familie | **unbekannt** (97x) |
| Häufigster Typ | **exe** (97x) |
| Hauptplattform | **Windows** |
| VT-angereichert | 1 Samples |
| MITRE gemappt | 0 Samples |
| Ø Dateigröße | 0.26 MB (σ=1.22) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `exe` | 97 | 97.0%  ███████████████████ |
| `zip` | 3 | 3.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 97 | 97.0% |
| 2 | RemusStealer | 2 | 2.0% |
| 3 | Tofsee | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Loader | 91 | 91.0% | 75% |
| Windows-Malware | 5 | 5.0% | 35% |
| Infostealer | 2 | 2.0% | 75% |
| Andere / Unbekannt | 1 | 1.0% | 20% |
| Trojaner | 1 | 1.0% | 65% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 76 | 76.0% |
| 🟠 HOCH | 18 | 18.0% |
| 🟡 MITTEL | 5 | 5.0% |
| 🟢 NIEDRIG | 1 | 1.0% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [dee3f579f77dd3…](https://bazaar.abuse.ch/sample/dee3f579f77dd31d40fd9676062d68183f37d849dd1b4e9bc71aeb21f3294a6f/) | RemusStealer | Infostealer | **82.2** | 🔴 KRITISCH | – | – | ? |
| [2540711d117c06…](https://bazaar.abuse.ch/sample/2540711d117c06e8b6e769fb49082b5d3dba64b6ca08e4dc848edd077c62a4d0/) | RemusStealer | Infostealer | **82.2** | 🔴 KRITISCH | – | – | ? |
| [9052573ef6bc5a…](https://bazaar.abuse.ch/sample/9052573ef6bc5a1d9b490ba350e6cc778e4b8e82507745437d68ce11fa237fba/) ⭐ | Tofsee | Trojaner | **81.5** | 🔴 KRITISCH | 15.1% | 🟡 SCHWACH ERKANNT | ✗ |
| [36c7dca83cd1f1…](https://bazaar.abuse.ch/sample/36c7dca83cd1f1b63a4a2936500b4727bdb30ea9d05a7d62ab75d7068d69ac95/) | unbekannt | Loader | **75.1** | 🔴 KRITISCH | – | – | ? |
| [511e5843c553dd…](https://bazaar.abuse.ch/sample/511e5843c553dde5bce13eb5adfc028cf91885d8dc99f81e703acff9923f557f/) | unbekannt | Loader | **75.1** | 🔴 KRITISCH | – | – | ? |
| [6a1c6e852023c0…](https://bazaar.abuse.ch/sample/6a1c6e852023c052fbe91d99f7f80c74c3a817769b23c7c3e819db9f0265e165/) | unbekannt | Loader | **75.1** | 🔴 KRITISCH | – | – | ? |
| [bb75e8b56b9179…](https://bazaar.abuse.ch/sample/bb75e8b56b91791ffa57285895c76bbd384cd521fe56fae86d33a6c1bdd46079/) | unbekannt | Loader | **75.1** | 🔴 KRITISCH | – | – | ? |
| [6a5591f454c38f…](https://bazaar.abuse.ch/sample/6a5591f454c38f256fe8cc91241d41f04b04b15e7ea0012e81bec8f7e148a50b/) | unbekannt | Loader | **75.1** | 🔴 KRITISCH | – | – | ? |
| [ef14dcd0e7057f…](https://bazaar.abuse.ch/sample/ef14dcd0e7057f0042daae5646417ac7823bfb9588f5e4b1f350fd797bfba97b/) | unbekannt | Loader | **75.1** | 🔴 KRITISCH | – | – | ? |
| [3fc784c2274a2a…](https://bazaar.abuse.ch/sample/3fc784c2274a2a510d17035f544b4174abc71beb1a19198bc24fffb001a966d1/) | unbekannt | Loader | **75.1** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.1% Erkennungsrate (6753/8327 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.1% | 6753/8327 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.5% | 6451/8327 |
| 6 | Kaspersky | 75.3% | 6268/8326 |
| 7 | Ad-Aware | 75.0% | 3/4 |
| 8 | Google | 71.3% | 5932/8323 |
| 9 | Rising | 68.6% | 5709/8327 |
| 10 | Varist | 66.1% | 5502/8322 |
| 11 | Tencent | 65.3% | 5292/8101 |
| 12 | Avast | 64.8% | 5393/8323 |
| 13 | AVG | 64.8% | 5393/8322 |
| 14 | huorong | 61.2% | 5094/8318 |
| 15 | McAfeeD | 61.1% | 5080/8319 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🪟 Windows | 97 | 97.0% |
| 📦 Archiv | 3 | 3.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| C2 / Nachladen | 91 | 91.0% |
| Unbekannt / nicht bestimmbar | 9 | 9.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇺🇸 US | 100 | 100.0% |

## MITRE ATT&CK

> 0 von 100 Samples konnten auf MITRE-Techniken gemappt werden.


## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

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

- **Remus** (99×)
- **exe** (97×)
- **dropped-by-Remus** (91×)
- **zip** (3×)
- **RemusStealer** (2×)
- **Tofsee** (1×)

## Änderungen – 24h-Vergleich

- ↑ **unbekannt** +59 (38→97)
- neu: **RemusStealer** (2)
- neu: **Tofsee** (1)
- weg: **Mirai** (war 53)
- weg: **Prometei** (war 7)
- weg: **VisionBot** (war 2)

## Änderungen – 7d-Vergleich

- ↑ **unbekannt** +59 (38→97)
- neu: **RemusStealer** (2)
- neu: **Tofsee** (1)
- weg: **Mirai** (war 37)
- weg: **VisionBot** (war 8)
- weg: **ConnectWise** (war 2)
- weg: **Prometei** (war 6)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 0.262 MB |
| σ Dateigröße | 1.216 MB |
| Ø Risiko-Score | 73.0/100 |
| Ø Klassifikations-Konfidenz | 72.3% |
| Samples mit VT | 1/100 |
| Samples mit MITRE | 0/100 |
| Eindeutige Familien | 3 |
| Eindeutige Tags | 6 |
| Unbekannte Familien | 1 (1.0%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 15:09 | [36c7dca83cd1…](https://bazaar.abuse.ch/sample/36c7dca83cd1f1b63a4a2936500b4727bdb30ea9d05a7d62ab75d7068d69ac95/) | `exe` | unbekannt | 75.1 | – | – | 🇺🇸US |
| 15:09 | [511e5843c553…](https://bazaar.abuse.ch/sample/511e5843c553dde5bce13eb5adfc028cf91885d8dc99f81e703acff9923f557f/) | `exe` | unbekannt | 75.1 | – | – | 🇺🇸US |
| 15:09 | [6a1c6e852023…](https://bazaar.abuse.ch/sample/6a1c6e852023c052fbe91d99f7f80c74c3a817769b23c7c3e819db9f0265e165/) | `exe` | unbekannt | 75.1 | – | – | 🇺🇸US |
| 15:09 | [bb75e8b56b91…](https://bazaar.abuse.ch/sample/bb75e8b56b91791ffa57285895c76bbd384cd521fe56fae86d33a6c1bdd46079/) | `exe` | unbekannt | 75.1 | – | – | 🇺🇸US |
| 15:09 | [73d95534ae00…](https://bazaar.abuse.ch/sample/73d95534ae0061a1dae471bdb2bed29e4b958af8d9b4ad148439edbccd56e463/) | `exe` | unbekannt | 39.1 | – | – | 🇺🇸US |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 16.12.2026 15:10 UTC*