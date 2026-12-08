# MalwareBazaar – 08.12.2026 17:52 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `8c7f234429d2abf24af3…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **16** |
| Höchster Score | **89.3/100** – 0a9cfaabd5703adb… |
| Häufigste Familie | **unbekannt** (73x) |
| Häufigster Typ | **exe** (95x) |
| Hauptplattform | **Windows** |
| VT-angereichert | 5 Samples |
| MITRE gemappt | 5 Samples |
| Ø Dateigröße | 3.33 MB (σ=2.61) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `exe` | 95 | 94.1%  ██████████████████ |
| `elf` | 6 | 5.9%  █ |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | unbekannt | 73 | 72.3% |
| 2 | FunStealer | 11 | 10.9% |
| 3 | njrat | 3 | 3.0% |
| 4 | AgentTesla | 3 | 3.0% |
| 5 | Stealer | 2 | 2.0% |
| 6 | DarkTortilla | 2 | 2.0% |
| 7 | a310Logger | 2 | 2.0% |
| 8 | Formbook | 2 | 2.0% |
| 9 | Trojan.GenericKD.82375903 | 1 | 1.0% |
| 10 | WARDENStealer | 1 | 1.0% |
| 11 | Win64:MalwareX-gen [Cryp] | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Windows-Malware | 75 | 74.3% | 35% |
| Infostealer | 14 | 13.9% | 78% |
| Linux-Malware | 6 | 5.9% | 45% |
| RAT | 3 | 3.0% | 95% |
| Trojaner | 3 | 3.0% | 65% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 16 | 15.8% |
| 🟠 HOCH | 4 | 4.0% |
| 🟡 MITTEL | 81 | 80.2% |
| 🟢 NIEDRIG | 0 | 0.0% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [0a9cfaabd5703a…](https://bazaar.abuse.ch/sample/0a9cfaabd5703adb8245179a900cff1ca771db878b30e7ead07608968da493d0/) | Formbook | Infostealer | **89.3** | 🔴 KRITISCH | – | – | ? |
| [a998632b770c6f…](https://bazaar.abuse.ch/sample/a998632b770c6fd7f2aa8aed2ce7698c33a011bdc70ff13b1fe56dd26ba5adcd/) | Formbook | Infostealer | **89.2** | 🔴 KRITISCH | – | – | ? |
| [3aef448ba459dd…](https://bazaar.abuse.ch/sample/3aef448ba459ddb0c00be92c7ac23c38b59e5ff402fafd4376bd8a11648b0ea6/) | njrat | RAT | **88.9** | 🔴 KRITISCH | – | – | ? |
| [4051c4408b4d03…](https://bazaar.abuse.ch/sample/4051c4408b4d03da0348a2c98478fea0cb43a3ca8989f88b15d87753f514b8fc/) | njrat | RAT | **88.9** | 🔴 KRITISCH | – | – | ? |
| [9ff01cf42f5219…](https://bazaar.abuse.ch/sample/9ff01cf42f521958a9975a2e292496373ab776aec4af9462e6f40fdc1e4a58a8/) | FunStealer | Infostealer | **80.9** | 🔴 KRITISCH | – | – | ? |
| [3975cfad532e9f…](https://bazaar.abuse.ch/sample/3975cfad532e9fb60d78656ad8ab6ed4b61a320056be087ec138d1cb3334d519/) | FunStealer | Infostealer | **80.9** | 🔴 KRITISCH | – | – | ? |
| [f8a0f13f149905…](https://bazaar.abuse.ch/sample/f8a0f13f1499055ea9181c24d55bd00bf247b1a532c1c90f7d8d2268127a6dd1/) | FunStealer | Infostealer | **80.9** | 🔴 KRITISCH | – | – | ? |
| [614189b65c470f…](https://bazaar.abuse.ch/sample/614189b65c470f4bd6a8461521429bf3a87d10a3c8d9ad1c98994948f69c4e4c/) | FunStealer | Infostealer | **80.8** | 🔴 KRITISCH | – | – | ? |
| [17c9780c2726cf…](https://bazaar.abuse.ch/sample/17c9780c2726cfed281887fa37cd1d3af40f678d17224efc63954a9d74720931/) | FunStealer | Infostealer | **80.8** | 🔴 KRITISCH | – | – | ? |
| [8cede0c1e0ba9a…](https://bazaar.abuse.ch/sample/8cede0c1e0ba9ad215bb7ff4f4cff7750e8a6a45a185a7ddd6210e2273f7896a/) | FunStealer | Infostealer | **80.8** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.1% Erkennungsrate (6718/8280 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.1% | 6718/8280 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.5% | 6416/8280 |
| 6 | Kaspersky | 75.3% | 6234/8279 |
| 7 | Ad-Aware | 75.0% | 3/4 |
| 8 | Google | 71.3% | 5899/8276 |
| 9 | Rising | 68.6% | 5683/8280 |
| 10 | Varist | 66.1% | 5473/8275 |
| 11 | Tencent | 65.3% | 5260/8054 |
| 12 | Avast | 64.9% | 5369/8276 |
| 13 | AVG | 64.9% | 5369/8275 |
| 14 | huorong | 61.2% | 5059/8271 |
| 15 | McAfeeD | 61.2% | 5063/8272 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🪟 Windows | 95 | 94.1% |
| 🐧 Linux | 6 | 5.9% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 101 | 100.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇭🇺 HU | 58 | 57.4% |
| 2 | 🇫🇷 FR | 35 | 34.7% |
| 3 | 🇳🇱 NL | 4 | 4.0% |
| 4 | 🇩🇪 DE | 3 | 3.0% |
| 5 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 5 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Collection | 5 |
| Command and Control | 3 |
| Credential Access | 2 |

<details><summary>0a9cfaabd5703adb8245… – Formbook | 🔴 KRITISCH 89.3/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Credential Access | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |
| Collection | [T1005](https://attack.mitre.org/techniques/T1005/) | Data from Local System |

</details>
<details><summary>a998632b770c6fd7f2aa… – Formbook | 🔴 KRITISCH 89.2/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Credential Access | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |
| Collection | [T1005](https://attack.mitre.org/techniques/T1005/) | Data from Local System |

</details>
<details><summary>3aef448ba459ddb0c00b… – njrat | 🔴 KRITISCH 88.9/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>
<details><summary>4051c4408b4d03da0348… – njrat | 🔴 KRITISCH 88.9/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Command and Control | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| Collection | [T1056](https://attack.mitre.org/techniques/T1056/) | Input Capture |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [cadced2bd166c1b359c7…](https://bazaar.abuse.ch/sample/cadced2bd166c1b359c7d21bf2868b3a8e4458df475f6260062c23f7c2b23f3b/)

- **Familie:** Trojan.GenericKD.82375903
- **Erkannt von:** 46 von 73 Engines (63.0%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Trojan.GenericKD.82375903
- **VT-Reputation:** 0
- **Microsoft Defender:** ✓ **JA** – `Trojan.GenericKD.82375903`

**Erkennende Engines (46/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Trojan.GenericKD.82375903` |
| APEX | `Malicious` |
| AVG | `Win64:MalwareX-gen [Pws]` |
| Antiy-AVL | `GrayWare/Win32.Wacapew` |
| Arcabit | `Trojan.Generic.D4E8F4DF` |
| Avast | `Win64:MalwareX-gen [Pws]` |
| Avira | `TR/W64.MalwareX` |
| BitDefender 🛡️ | `Trojan.GenericKD.82375903` |
| Bkav | `W32.Malware.30A52D36` |
| CTX | `exe.trojan.generic` |
| CrowdStrike | `win/malicious_confidence_90% (D)` |
| Cylance | `Unsafe` |
| Cynet | `Malicious (score: 99)` |
| DeepInstinct | `MALICIOUS` |
| ESET-NOD32 | `Win64/Kryptik.HTB trojan` |
| Elastic | `malicious (high confidence)` |
| Emsisoft | `Trojan.GenericKD.82375903 (B)` |
| F-Secure | `Trojan.TR/W64.MalwareX` |
| Fortinet | `W64/Kryptik.HTB!tr` |
| GData | `Trojan.GenericKD.82375903` |
| Google | `Detected` |
| Gridinsoft | `Trojan.Win64.Agent.sa` |
| Ikarus | `Trojan.Win64.Wacatac` |
| K7AntiVirus | `Trojan ( 006e8dee1 )` |
| K7GW | `Trojan ( 006e8dee1 )` |
| Kaspersky | `Trojan.Win32.Agent.xyfbyj` |
| Kingsoft | `malware.kb.a.779` |
| Lionic | `Trojan.Win32.Agent.Y!c` |
| Malwarebytes | `Trojan.Injector.RND.Generic` |
| MaxSecure | `Trojan.W32.251126.WardenStealer.a.swat.YR` |
| McAfeeD | `Trojan:Win/Wacapew.GFV` |
| MicroWorld-eScan | `Trojan.GenericKD.82375903` |
| Microsoft 🛡️ | `Trojan:Win32/Wacatac.B!ml` |
| Paloalto | `generic.ml` |
| Rising | `Trojan.Kryptik@AI.96 (RDML:NibeER/sd0Zhzz3eFWDS0g)` |
| Sangfor | `Trojan.Win32.Kryptik.V4ki` |
| SentinelOne | `Static AI - Suspicious PE` |
| Sophos | `Mal/Generic-S` |
| Symantec | `ML.Attribute.HighConfidence` |
| Tencent | `Trojan.Win64.Shellcoderunner.16009525` |
| TrellixENS | `Artemis!53E967B225AE` |
| VIPRE | `Trojan.GenericKD.82375903` |
| Varist | `W64/Agent.NRC.gen!Eldorado` |
| Webroot | `Win.Malware.Gen` |
| alibabacloud | `Trojan:Win/Wacapew.C9nj` |
| huorong | `Trojan/W64.Agent.dl!crit` |

### [0ff9b5c258d5270796cc…](https://bazaar.abuse.ch/sample/0ff9b5c258d5270796ccd5334141c925bc79a16d27c93cb663376aa4fb5ccfe6/)

- **Familie:** Stealer
- **Erkannt von:** 34 von 73 Engines (46.6%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Trojan.Stealer.3044
- **VT-Reputation:** 0
- **Microsoft Defender:** ✓ **JA** – `Trojan.Stealer.3044`

**Erkennende Engines (34/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Trojan.Stealer.3044` |
| APEX | `Malicious` |
| AVG | `Win64:MalwareX-gen [Pws]` |
| AhnLab-V3 | `Trojan/Win.MalwareX-gen.R799187` |
| Arcabit | `Trojan.Stealer.DBE4` |
| Avast | `Win64:MalwareX-gen [Pws]` |
| Avira | `TR/W64.MalwareX` |
| BitDefender 🛡️ | `Trojan.Stealer.3044` |
| Bkav | `W32.Malware.E238D89` |
| CTX | `exe.trojan.generic` |
| CrowdStrike | `win/malicious_confidence_90% (W)` |
| Cylance | `Unsafe` |
| Cynet | `Malicious (score: 99)` |
| DeepInstinct | `MALICIOUS` |
| DrWeb | `Trojan.Packed2.51953` |
| ESET-NOD32 | `Win64/GenKryptik.HVMO trojan` |
| Elastic | `malicious (high confidence)` |
| Emsisoft | `Trojan.Stealer.3044 (B)` |
| F-Secure | `Trojan.TR/W64.MalwareX` |
| Fortinet | `W64/GenKryptik.HVMO!tr` |
| GData | `Trojan.Stealer.3044` |
| Google | `Detected` |
| Ikarus | `Trojan-Spy.Win64.FunStealer` |
| Malwarebytes | `Spyware.Stealer` |
| MaxSecure | `Trojan.W32.051126.Lazy.742399.YR` |
| McAfeeD | `ti!0FF9B5C258D5` |
| MicroWorld-eScan | `Trojan.Stealer.3044` |
| Rising | `Trojan.Kryptik@AI.98 (RDML:ULq4WRpZk060LPDvYwlu8Q)` |
| Symantec | `ML.Attribute.HighConfidence` |
| Tencent | `Trojan.Win64.Agent.16006303` |
| VIPRE | `Trojan.Stealer.3044` |
| Varist | `W64/Agent.NNG.gen!Eldorado` |
| Webroot | `Win.Trojan.Gen` |
| huorong | `Trojan/W64.Agent.dp!crit` |

### [382012bffc1c7fe2ff82…](https://bazaar.abuse.ch/sample/382012bffc1c7fe2ff82f8845dab57d97ed55f7caaeaaa612168d2e45d882fde/)

- **Familie:** Stealer
- **Erkannt von:** 35 von 73 Engines (47.9%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Trojan.Stealer.3044
- **VT-Reputation:** 0
- **Microsoft Defender:** ✓ **JA** – `Trojan.Stealer.3044`

**Erkennende Engines (35/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Trojan.Stealer.3044` |
| AVG | `Win64:MalwareX-gen [Pws]` |
| AhnLab-V3 | `Trojan/Win.MalwareX-gen.R799187` |
| Arcabit | `Trojan.Stealer.DBE4` |
| Avast | `Win64:MalwareX-gen [Pws]` |
| Avira | `TR/W64.MalwareX` |
| BitDefender 🛡️ | `Trojan.Stealer.3044` |
| Bkav | `W32.Malware.11D7938E` |
| CTX | `exe.trojan.generic` |
| CrowdStrike | `win/malicious_confidence_90% (W)` |
| Cylance | `Unsafe` |
| Cynet | `Malicious (score: 99)` |
| DeepInstinct | `MALICIOUS` |
| DrWeb | `Trojan.Packed2.51953` |
| ESET-NOD32 | `Win64/GenKryptik.HVMO trojan` |
| Elastic | `malicious (high confidence)` |
| Emsisoft | `Trojan.Stealer.3044 (B)` |
| F-Secure | `Trojan.TR/W64.MalwareX` |
| Fortinet | `W64/GenKryptik.HVMO!tr` |
| GData | `Trojan.Stealer.3044` |
| Google | `Detected` |
| Ikarus | `Trojan-Spy.Win64.FunStealer` |
| Malwarebytes | `Spyware.Stealer` |
| MaxSecure | `Trojan.W32.051126.Lazy.742399.YR` |
| McAfeeD | `ti!382012BFFC1C` |
| MicroWorld-eScan | `Trojan.Stealer.3044` |
| Microsoft 🛡️ | `Trojan:Win64/Yogi.GB!MTB` |
| Rising | `Trojan.Kryptik@AI.93 (RDML:ijsCDgG3iAUIT2/eEcCPiw)` |
| Sophos | `Mal/Generic-S` |
| Symantec | `ML.Attribute.HighConfidence` |
| Tencent | `Trojan.Win64.Agent.16006303` |
| VIPRE | `Trojan.Stealer.3044` |
| Varist | `W64/Agent.NNG.gen!Eldorado` |
| Webroot | `Win.Trojan.Gen` |
| huorong | `Trojan/W64.Agent.dp!crit` |

### [3412752b092919d4b7af…](https://bazaar.abuse.ch/sample/3412752b092919d4b7af0030456bc335cef2f99b6e7d62ea01533f3b560b7f60/)

- **Familie:** Win64:MalwareX-gen [Cryp]
- **Erkannt von:** 26 von 74 Engines (35.1%)
- **Erkennungsqualität:** 🟡 SCHWACH ERKANNT
- **Häufigster Name:** Win64:MalwareX-gen [Cryp]
- **VT-Reputation:** 0
- **Microsoft Defender:** ✗ **NEIN** – nicht erkannt

**Erkennende Engines (26/74):**

| Engine | Erkannter Name |
|--------|----------------|
| APEX | `Malicious` |
| AVG | `Win64:MalwareX-gen [Cryp]` |
| AhnLab-V3 | `Trojan/Win.MalwareX-gen.R799187` |
| Avast | `Win64:MalwareX-gen [Cryp]` |
| Avira | `TR/W64.MalwareX` |
| Bkav | `W32.Malware.5ED8510E` |
| CrowdStrike | `win/malicious_confidence_100% (D)` |
| Cylance | `Unsafe` |
| Cynet | `Malicious (score: 99)` |
| DeepInstinct | `MALICIOUS` |
| ESET-NOD32 | `Win64/GenKryptik_AGen.HAO trojan` |
| Elastic | `malicious (high confidence)` |
| F-Secure | `Trojan.TR/W64.MalwareX` |
| Fortinet | `W64/GenKryptik.HVMO!tr` |
| Google | `Detected` |
| Ikarus | `Trojan.Win64.Krypt` |
| Malwarebytes | `Malware.AI.1987645936` |
| MaxSecure | `Trojan.W32.051126.Lazy.742399.YR` |
| Microsoft 🛡️ | `Trojan:Win32/Wacatac.B!ml` |
| Rising | `Trojan.Kryptik@AI.100 (RDML:Ey7lBwP8EZqUInsMB74Zhw)` |
| Sangfor | `Suspicious.Win32.Save.a` |
| Sophos | `Generic ML PUA (PUA)` |
| Symantec | `ML.Attribute.HighConfidence` |
| Tencent | `Trojan.Win64.Agent.16006310` |
| Varist | `W64/Agent.NNG.gen!Eldorado` |
| Webroot | `Win.Trojan.Gen` |

### [8c7f234429d2abf24af3…](https://bazaar.abuse.ch/sample/8c7f234429d2abf24af3dc8f3eba810ac07596d04f93e040e6c4a7c031a76f69/) ⭐ **WOCHEN-SAMPLE**

- **Familie:** njrat
- **Erkannt von:** 54 von 73 Engines (74.0%)
- **Erkennungsqualität:** ✅ GUT ERKANNT
- **Häufigster Name:** Gen:Heur.MSIL.Krypt.!cdmip!.2
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Gen:Heur.MSIL.Krypt.!cdmip!.2`

**Erkennende Engines (54/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Spyware.GenericAD.Agent` |
| APEX | `Malicious` |
| AhnLab-V3 | `Malware/Gen.RL_Reputation.C4341029` |
| Antiy-AVL | `Trojan/MSIL.Bladabindi` |
| Arcabit | `Trojan.MSIL.Krypt.!cdmip!.2` |
| Avira | `TR/Dropper.Gen` |
| BitDefender 🛡️ | `Gen:Heur.MSIL.Krypt.!cdmip!.2` |
| Bkav | `W32.Malware.596430E` |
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
| Sophos | `Troj/MSIL-TMU` |
| Symantec | `Backdoor.Ratenjay!gen3` |
| Tencent | `Trojan.Msil.Bladabindi.16009413` |
| Trapmine | `malicious.moderate.ml.score` |
| TrendMicro-HouseCall | `Trojan.Win32.VSX.PE04CAR` |
| VBA32 | `Trojan.MSIL.Bladabindi.Heur` |
| VIPRE | `Gen:Heur.MSIL.Krypt.!cdmip!.2` |
| Varist | `W32/Bladabindi.HK.gen!Eldorado` |
| ViRobot | `Trojan.Win.Z.Bladabindi.21504.WX` |
| VirIT | `Trojan.Win32.MSIL_Heur.A` |
| Webroot | `W32.Malware.gen` |
| ZoneAlarm | `Troj/MSIL-TMU` |
| alibabacloud | `Trojan:MSIL/Bladabindi.HTZ2XJC` |
| huorong | `Trojan/MSIL.Agent.q` |


## Top Tags

- **exe** (94×)
- **FunStealer** (11×)
- **signed** (8×)
- **elf** (6×)
- **upx-dec** (3×)
- **upx** (3×)
- **AgentTesla** (3×)
- **njrat** (2×)
- **RAT** (2×)
- **DarkTortilla** (2×)
- **a310Logger** (2×)
- **Formbook** (2×)
- **SSH** (1×)
- **WARDENStealer** (1×)

## Änderungen – 24h-Vergleich

- ↑ **unbekannt** +25 (48→73)
- neu: **FunStealer** (11)
- ↑ **njrat** +1 (2→3)
- neu: **AgentTesla** (3)
- neu: **Stealer** (2)
- neu: **DarkTortilla** (2)
- neu: **a310Logger** (2)
- neu: **Formbook** (2)
- neu: **Trojan.GenericKD.82375903** (1)
- neu: **WARDENStealer** (1)
- weg: **Mirai** (war 12)
- weg: **Snowlight** (war 10)
- weg: **ConnectWise** (war 8)
- weg: **DDoSAgent** (war 4)
- weg: **Prometei** (war 3)
- weg: **RemusStealer** (war 2)

## Änderungen – 7d-Vergleich

- ↑ **unbekannt** +20 (53→73)
- neu: **FunStealer** (11)
- ↑ **njrat** +1 (2→3)
- neu: **AgentTesla** (3)
- neu: **Stealer** (2)
- neu: **DarkTortilla** (2)
- neu: **a310Logger** (2)
- neu: **Formbook** (2)
- neu: **Trojan.GenericKD.82375903** (1)
- neu: **WARDENStealer** (1)
- weg: **Mirai** (war 15)
- weg: **Prometei** (war 4)
- weg: **CoinMiner** (war 3)
- weg: **VShell** (war 7)
- weg: **SalatStealer** (war 2)
- weg: **Snowlight** (war 3)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 3.334 MB |
| σ Dateigröße | 2.611 MB |
| Ø Risiko-Score | 46.5/100 |
| Ø Klassifikations-Konfidenz | 44.2% |
| Samples mit VT | 5/101 |
| Samples mit MITRE | 5/101 |
| Eindeutige Familien | 11 |
| Eindeutige Tags | 14 |
| Unbekannte Familien | 0 (0.0%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 17:44 | [493242cf722c…](https://bazaar.abuse.ch/sample/493242cf722c2c664d12e8392d0722778bf6718c29d2756587c4234e710c1723/) | `elf` | unbekannt | 43.2 | – | – | 🇳🇱NL |
| 17:44 | [5544307c4321…](https://bazaar.abuse.ch/sample/5544307c43211f04a0a772a21509ac4761fa2aa3c59e8cfb74145b16b1cbb603/) | `elf` | unbekannt | 43.2 | – | – | 🇩🇪DE |
| 17:05 | [81841f439009…](https://bazaar.abuse.ch/sample/81841f439009c49230d7eb40d515d4f7e6b6369485b6fdc93ff8f97231ea812e/) | `elf` | unbekannt | 42.7 | – | – | 🇫🇷FR |
| 16:50 | [92fdffc03df4…](https://bazaar.abuse.ch/sample/92fdffc03df48a27f606f0b1eb80a7553618757bd4a6c098a91b7b990a0448f3/) | `elf` | unbekannt | 42.4 | – | – | 🇫🇷FR |
| 16:50 | [3aef448ba459…](https://bazaar.abuse.ch/sample/3aef448ba459ddb0c00be92c7ac23c38b59e5ff402fafd4376bd8a11648b0ea6/) | `exe` | njrat | 88.9 | – | – | 🇳🇱NL |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 08.12.2026 17:52 UTC*