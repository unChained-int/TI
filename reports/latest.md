# MalwareBazaar – 09.12.2026 17:43 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `dca3fbe174b1693ef8f5…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **48** |
| Höchster Score | **96.8/100** – 29bd14f0232bf4f1… |
| Häufigste Familie | **Mirai** (34x) |
| Häufigster Typ | **elf** (53x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 4 Samples |
| MITRE gemappt | 38 Samples |
| Ø Dateigröße | 8.30 MB (σ=23.85) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 53 | 52.5%  ██████████ |
| `apk` | 14 | 13.9%  ██ |
| `exe` | 11 | 10.9%  ██ |
| `jar` | 7 | 6.9%  █ |
| `sh` | 4 | 4.0%   |
| `msi` | 3 | 3.0%   |
| `dll` | 2 | 2.0%   |
| `bat` | 2 | 2.0%   |
| `pl` | 1 | 1.0%   |
| `tar` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | Mirai | 34 | 33.7% |
| 2 | unbekannt | 27 | 26.7% |
| 3 | VisionBot | 12 | 11.9% |
| 4 | SilentNet | 7 | 6.9% |
| 5 | ConnectWise | 6 | 5.9% |
| 6 | ValleyRAT | 5 | 5.0% |
| 7 | njrat | 3 | 3.0% |
| 8 | Ngioweb | 2 | 2.0% |
| 9 | KongTuke | 2 | 2.0% |
| 10 | WannaCry | 1 | 1.0% |
| 11 | Prometei | 1 | 1.0% |
| 12 | Adware.Generic | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Botnet/IoT | 34 | 33.7% | 95% |
| Linux-Malware | 18 | 17.8% | 45% |
| Android-Malware | 14 | 13.9% | 45% |
| Andere / Unbekannt | 12 | 11.9% | 20% |
| RAT | 11 | 10.9% | 80% |
| Windows-Malware | 4 | 4.0% | 35% |
| Skript/Dropper | 3 | 3.0% | 35% |
| Trojaner | 3 | 3.0% | 65% |
| Ransomware | 1 | 1.0% | 95% |
| Maldoc | 1 | 1.0% | 35% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 48 | 47.5% |
| 🟠 HOCH | 1 | 1.0% |
| 🟡 MITTEL | 40 | 39.6% |
| 🟢 NIEDRIG | 12 | 11.9% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [29bd14f0232bf4…](https://bazaar.abuse.ch/sample/29bd14f0232bf4f15b33de42ff7a22387b3f8ccd304dc2afe4296c0916f03a91/) | WannaCry | Ransomware | **96.8** | 🔴 KRITISCH | – | – | ? |
| [34a2aa7769eb65…](https://bazaar.abuse.ch/sample/34a2aa7769eb65fa975d8eb72035d128519f0d4c2e07f3c2dca2e5e82654cf64/) | njrat | RAT | **88.8** | 🔴 KRITISCH | – | – | ? |
| [fa7d7651646536…](https://bazaar.abuse.ch/sample/fa7d76516465364b6ff53cb06b5cbfc68620de2cb71ed4337d19ac33f8b06765/) | njrat | RAT | **88.8** | 🔴 KRITISCH | – | – | ? |
| [9b4dee54a72f60…](https://bazaar.abuse.ch/sample/9b4dee54a72f6056bbd1a55f9d573228b56292c4691ceb193d92f92219187864/) | njrat | RAT | **87.2** | 🔴 KRITISCH | – | – | ? |
| [749df9b22a4d5a…](https://bazaar.abuse.ch/sample/749df9b22a4d5afb201d09a60639be01de74dec0d107549e7796a89220fab7b9/) | Mirai | Botnet/IoT | **84.9** | 🔴 KRITISCH | 13.7% | 🟡 SCHWACH ERKANNT | ✗ |
| [a32bbb73b64718…](https://bazaar.abuse.ch/sample/a32bbb73b647188ef99137c54e2787dca7df6958e58a86e6442717c7820b3920/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [5164035fcb8539…](https://bazaar.abuse.ch/sample/5164035fcb853939991a85e6db5e4d41b5982f4a4fdcc41b66dc4100a6c0a33c/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |
| [df014c04e8cebb…](https://bazaar.abuse.ch/sample/df014c04e8cebbee373304aead23646c39bcc543c55261458f5440801f764a72/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |
| [1e491417e85c7f…](https://bazaar.abuse.ch/sample/1e491417e85c7f9810795bb5e5efaa7cac30d0202649f73a0a524f15ab3ac336/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |
| [c835ca9cc9169a…](https://bazaar.abuse.ch/sample/c835ca9cc9169a6f76240683f865dc7c0e9a4f86620f90632c253beccb3ae5fc/) | Mirai | Botnet/IoT | **84.2** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.1% Erkennungsrate (6722/8289 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.1% | 6722/8289 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.5% | 6421/8289 |
| 6 | Kaspersky | 75.3% | 6241/8288 |
| 7 | Ad-Aware | 75.0% | 3/4 |
| 8 | Google | 71.3% | 5904/8285 |
| 9 | Rising | 68.6% | 5686/8289 |
| 10 | Varist | 66.1% | 5477/8284 |
| 11 | Tencent | 65.3% | 5265/8063 |
| 12 | Avast | 64.9% | 5374/8285 |
| 13 | AVG | 64.9% | 5374/8284 |
| 14 | huorong | 61.2% | 5066/8280 |
| 15 | McAfeeD | 61.2% | 5065/8281 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 57 | 56.4% |
| 🪟 Windows | 19 | 18.8% |
| 🤖 Android | 14 | 13.9% |
| ❓ Unbekannt | 9 | 8.9% |
| 📄 Dokument | 1 | 1.0% |
| 📦 Archiv | 1 | 1.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 82 | 81.2% |
| APK-Sideloading | 14 | 13.9% |
| Trojanisierte Software | 3 | 3.0% |
| Exploit / N-Day | 1 | 1.0% |
| Phishing / E-Mail-Anhang | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 45 | 44.6% |
| 2 | 🇸🇬 SG | 19 | 18.8% |
| 3 | 🇺🇸 US | 9 | 8.9% |
| 4 | 🇳🇱 NL | 7 | 6.9% |
| 5 | 🇷🇴 RO | 7 | 6.9% |
| 6 | 🇯🇵 JP | 5 | 5.0% |
| 7 | 🇨🇭 CH | 4 | 4.0% |
| 8 | 🇭🇺 HU | 3 | 3.0% |
| 9 | 🌐 EE | 1 | 1.0% |
| 10 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 38 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 34 |
| Lateral Movement | 34 |
| Command and Control | 4 |
| Collection | 4 |

<details><summary>34a2aa7769eb65fa975d… – njrat | 🔴 KRITISCH 88.8/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>fa7d76516465364b6ff5… – njrat | 🔴 KRITISCH 88.8/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>9b4dee54a72f6056bbd1… – njrat | 🔴 KRITISCH 87.2/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>749df9b22a4d5afb201d… – Mirai | 🔴 KRITISCH 84.9/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [749df9b22a4d5afb201d…](https://bazaar.abuse.ch/sample/749df9b22a4d5afb201d09a60639be01de74dec0d107549e7796a89220fab7b9/)

- **Familie:** Mirai
- **Erkannt von:** 10 von 73 Engines (13.7%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:Mirai-DIL [Trj]
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (10/73):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:Mirai-DIL [Trj]` |
| Avast | `ELF:Mirai-DIL [Trj]` |
| Avira | `TR/LINUX.Mirai.DIL` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.Mirai.10456` |
| F-Secure | `Trojan.TR/LINUX.Mirai.DIL` |
| Google | `Detected` |
| Ikarus | `Trojan.Linux.Crypt` |
| Kaspersky | `HEUR:Backdoor.Linux.Mirai.lu` |
| huorong | `Trojan/Linux.Mirai.b` |

### [1b237a01e4662c2e3254…](https://bazaar.abuse.ch/sample/1b237a01e4662c2e32544d5e2bae284b6ad8ced0120fa952dc3b89989122396b/)

- **Familie:** VisionBot
- **Erkannt von:** 8 von 73 Engines (11.0%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:Agent-EDB [Trj]
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (8/73):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:Agent-EDB [Trj]` |
| Avast | `ELF:Agent-EDB [Trj]` |
| Avast-Mobile | `FileRepMalware [Trj]` |
| DrWeb | `Linux.BackDoor.Vision.161` |
| ESET-NOD32 | `Linux/DDoS.Agent.JR trojan` |
| Kaspersky | `HEUR:Trojan.Linux.Agent.zb` |
| Microsoft 🛡️ | `Trojan:Script/Wacatac.C!ml` |
| huorong | `Trojan/Linux.Mirai.kx` |

### [b97a034623685b1825ee…](https://bazaar.abuse.ch/sample/b97a034623685b1825eec9ac8d883c1351bd47dcfed8cfb38da488d60f2fa7f4/)

- **Familie:** VisionBot
- **Erkannt von:** 10 von 73 Engines (13.7%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** ELF:Agent-EDA [Trj]
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (10/73):**

| Engine | Erkannter Name |
|--------|----------------|
| AVG | `ELF:Agent-EDA [Trj]` |
| Avast | `ELF:Agent-EDA [Trj]` |
| Avira | `TR/LINUX.Agent.EDA` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.BackDoor.Vision.161` |
| ESET-NOD32 | `Linux/DDoS.Agent.JR trojan` |
| F-Secure | `Trojan.TR/LINUX.Agent.EDA` |
| Kaspersky | `HEUR:Trojan.Linux.Agent.zb` |
| Kingsoft | `Linux.Trojan.Agent.zb` |
| huorong | `Trojan/Linux.Mirai.kx` |

### [dca3fbe174b1693ef8f5…](https://bazaar.abuse.ch/sample/dca3fbe174b1693ef8f56558e13ae06ad583fe48711a977e4c44af00fe532000/) ⭐ **WOCHEN-SAMPLE**

- **Familie:** ConnectWise
- **Erkannt von:** 19 von 73 Engines (26.0%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Trojan.Win32.ConnectWise.4!c
- **VT-Reputation:** -11
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (19/73):**

| Engine | Erkannter Name |
|--------|----------------|
| Cylance | `Unsafe` |
| DeepInstinct | `MALICIOUS` |
| DrWeb | `Program.RemoteAdmin.975` |
| ESET-NOD32 | `Win32/RemoteAdmin.ConnectWiseControl.Q potentially unsafe application` |
| Google | `Detected` |
| Jiangmin | `Trojan.Agent.edgo` |
| Kaspersky | `not-a-virus:HEUR:RemoteAdmin.Win32.ConnectWise.gen` |
| Lionic | `Trojan.Win32.ConnectWise.4!c` |
| Microsoft 🛡️ | `Trojan:Win32/Wacatac.B!ml` |
| NANO-Antivirus | `Riskware.Win32.RemoteAdmin.ljylbz` |
| Rising | `Hacktool.ConnectWiseControl!8.17790 (CLOUD)` |
| SentinelOne | `Static AI - Suspicious PE` |
| Tencent | `Hacktool.Win32.ScreenConnect.16007504` |
| VBA32 | `BScope.Riskware.ConnectWise` |
| Varist | `W32/ConnectWise.AB.gen!Eldorado` |
| VirIT | `Trojan.Win32.GenusC.IYJ` |
| Yandex | `Riskware.RemoteAdmin!O4vT/8AeK2A` |
| Zillya | `Tool.Convagent.Win32.869` |
| huorong | `HackTool/ConnectWiseControl.i` |


## Top Tags

- **elf** (50×)
- **Mirai** (34×)
- **signed** (16×)
- **apk** (14×)
- **bankbot** (14×)
- **hqwar** (14×)
- **exe** (10×)
- **VisionBot** (10×)
- **honeypot** (8×)
- **jar** (7×)
- **java** (7×)
- **python** (7×)
- **silentnet** (7×)
- **ValleyRAT** (6×)
- **ConnectWise** (5×)

## Änderungen – 24h-Vergleich

- ↑ **Mirai** +20 (14→34)
- ↓ **unbekannt** -21 (48→27)
- ↓ **VisionBot** -4 (16→12)
- neu: **SilentNet** (7)
- ↑ **ConnectWise** +2 (4→6)
- neu: **ValleyRAT** (5)
- ↑ **njrat** +1 (2→3)
- neu: **Ngioweb** (2)
- neu: **KongTuke** (2)
- neu: **WannaCry** (1)
- weg: **FunStealer** (war 6)
- weg: **AgentTesla** (war 2)
- weg: **Snowlight** (war 2)

## Änderungen – 7d-Vergleich

- ↑ **Mirai** +19 (15→34)
- ↓ **unbekannt** -23 (50→27)
- ↑ **VisionBot** +10 (2→12)
- neu: **SilentNet** (7)
- ↑ **ConnectWise** +5 (1→6)
- neu: **ValleyRAT** (5)
- ↑ **njrat** +1 (2→3)
- neu: **Ngioweb** (2)
- neu: **KongTuke** (2)
- neu: **WannaCry** (1)
- weg: **VShell** (war 7)
- weg: **SalatStealer** (war 2)
- weg: **Snowlight** (war 4)
- weg: **CoinMiner** (war 2)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 8.301 MB |
| σ Dateigröße | 23.846 MB |
| Ø Risiko-Score | 59.7/100 |
| Ø Klassifikations-Konfidenz | 63.0% |
| Samples mit VT | 4/101 |
| Samples mit MITRE | 38/101 |
| Eindeutige Familien | 12 |
| Eindeutige Tags | 53 |
| Unbekannte Familien | 12 (11.9%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 17:40 | [bd0de49bbbe6…](https://bazaar.abuse.ch/sample/bd0de49bbbe6144e75577270eb49d84b7e504fd213cf79ca067c18274248b893/) | `sh` | unbekannt | 32.7 | – | – | 🇩🇪DE |
| 17:32 | [a32bbb73b647…](https://bazaar.abuse.ch/sample/a32bbb73b647188ef99137c54e2787dca7df6958e58a86e6442717c7820b3920/) | `elf` | Mirai | 84.4 | – | – | 🌐CH |
| 17:22 | [5164035fcb85…](https://bazaar.abuse.ch/sample/5164035fcb853939991a85e6db5e4d41b5982f4a4fdcc41b66dc4100a6c0a33c/) | `elf` | Mirai | 84.2 | – | – | 🇩🇪DE |
| 17:22 | [e33036c75de9…](https://bazaar.abuse.ch/sample/e33036c75de932fa9c03d878de5c1f6c5c17791f28bb11ab5d2c28c4abecd850/) | `elf` | unbekannt | 43.0 | – | – | 🇩🇪DE |
| 17:22 | [7418d480dc25…](https://bazaar.abuse.ch/sample/7418d480dc253e0e9111378e523c5a02a03e83b7e94bb1d3dc244c038ca849f6/) | `elf` | unbekannt | 43.0 | – | – | 🇩🇪DE |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 09.12.2026 17:43 UTC*