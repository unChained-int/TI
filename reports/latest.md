# MalwareBazaar – 23.12.2026 08:41 UTC

Dieser Run hat **100 neue Samples** gefunden (von 100 geprüft).

> ⭐ **Wochen-Sample aktiv:** `9052573ef6bc5a1d9b49…` wird diese Woche dauerhaft getrackt.

---

## Überblick

| | |
|---|---|
| Neue Samples | **101** |
| Kritisch (≥75) | **63** |
| Höchster Score | **84.4/100** – c2080f4fac777f94… |
| Häufigste Familie | **Mirai** (62x) |
| Häufigster Typ | **elf** (84x) |
| Hauptplattform | **Linux** |
| VT-angereichert | 3 Samples |
| MITRE gemappt | 62 Samples |
| Ø Dateigröße | 0.44 MB (σ=1.11) |

## Dateitypen

| Typ | Anzahl | Anteil |
|-----|--------|--------|
| `elf` | 84 | 83.2%  ████████████████ |
| `exe` | 8 | 7.9%  █ |
| `hta` | 4 | 4.0%   |
| `sh` | 2 | 2.0%   |
| `js` | 2 | 2.0%   |
| `rar` | 1 | 1.0%   |

## Familien / Signaturen

| # | Familie | Anzahl | Anteil |
|---|---------|--------|--------|
| 1 | Mirai | 62 | 61.4% |
| 2 | unbekannt | 27 | 26.7% |
| 3 | Prometei | 9 | 8.9% |
| 4 | WARDENStealer | 1 | 1.0% |
| 5 | AgentTesla | 1 | 1.0% |
| 6 | Tofsee | 1 | 1.0% |

## Klassifikation

> Erkennungslogik: (1) Signatur-Lookup → (2) Tag-Keywords → (3) VT-Daten → (4) Dateityp-Heuristik

| Kategorie | Anzahl | Anteil | Konfidenz |
|-----------|--------|--------|-----------|
| Botnet/IoT | 62 | 61.4% | 95% |
| Linux-Malware | 21 | 20.8% | 45% |
| Skript/Dropper | 6 | 5.9% | 35% |
| Windows-Malware | 5 | 5.0% | 35% |
| Andere / Unbekannt | 2 | 2.0% | 20% |
| Infostealer | 2 | 2.0% | 75% |
| Trojaner | 2 | 2.0% | 65% |
| Loader | 1 | 1.0% | 75% |

## Risiko-Score

> **VT-Erkennung: NIEDRIGE Rate = GEFÄHRLICH** (Malware ist evasiv, kaum erkannt)
> Formel (mit VT):  `R = (0.35·Severity + 0.30·Signalstärke + 0.25·Evasivität + 0.10·Aktualität) × 100`
> Evasivität = `1 - VT_Rate` → 1/70 erkannt → s_det = 0.986 (maximal evasiv = gefährlich)

| Level | Samples | Anteil |
|-------|---------|--------|
| 🔴 KRITISCH | 63 | 62.4% |
| 🟠 HOCH | 4 | 4.0% |
| 🟡 MITTEL | 32 | 31.7% |
| 🟢 NIEDRIG | 2 | 2.0% |

**Top 10 nach Score:**

| SHA256 | Familie | Kat. | Score | Level | VT-Rate | Erkennungsqualität | Defender |
|--------|---------|------|-------|-------|---------|-------------------|----------|
| [c2080f4fac777f…](https://bazaar.abuse.ch/sample/c2080f4fac777f94e584fe6468c8a821f7ddabf54d201561a86a0bd7d5aa0a81/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [b2fd164df1427f…](https://bazaar.abuse.ch/sample/b2fd164df1427fe07fe19d451acf42e81a7668ef488beb3ce280027f36b76d88/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [9e3a2cf79d356a…](https://bazaar.abuse.ch/sample/9e3a2cf79d356abdaa7aafd4cf2727316c18b1c97d980f4899bdddd231b519d6/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [6b611991f13fb1…](https://bazaar.abuse.ch/sample/6b611991f13fb1f198f03476c93e354510bafbf0854df580ae3e97847c1b887a/) | Mirai | Botnet/IoT | **84.4** | 🔴 KRITISCH | – | – | ? |
| [53819ae667b0f0…](https://bazaar.abuse.ch/sample/53819ae667b0f051466be3374ff9b6bcaa2b808d6854e77613ffdf6142578f02/) | Mirai | Botnet/IoT | **84.3** | 🔴 KRITISCH | – | – | ? |
| [fbddbc5416afc8…](https://bazaar.abuse.ch/sample/fbddbc5416afc804c27d6801bbfd0b37540281ba32eed58085a2ca216fbdf06e/) | Mirai | Botnet/IoT | **84.3** | 🔴 KRITISCH | – | – | ? |
| [993f89cf1c3f7c…](https://bazaar.abuse.ch/sample/993f89cf1c3f7c96e123867e83c3347d9a006d6075bcbc4cdda0f3a6f2cc4016/) | Mirai | Botnet/IoT | **84.3** | 🔴 KRITISCH | – | – | ? |
| [d04153c670c374…](https://bazaar.abuse.ch/sample/d04153c670c3744dfdd2b8eb1bf9533e423d59322a0edb71a5abe95aa3cae95e/) | Mirai | Botnet/IoT | **84.3** | 🔴 KRITISCH | – | – | ? |
| [99bb9d32fbb122…](https://bazaar.abuse.ch/sample/99bb9d32fbb122d6f3f31a10d09a7e98638a5d262d3b09bd227292fe499a9dd8/) | Mirai | Botnet/IoT | **84.3** | 🔴 KRITISCH | – | – | ? |
| [ef4a824ae49214…](https://bazaar.abuse.ch/sample/ef4a824ae492147a70ff4c5995a6dcd708d8dd36486ec177506ecbab8ec9bd0d/) | Mirai | Botnet/IoT | **84.3** | 🔴 KRITISCH | – | – | ? |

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

**Microsoft Defender (Pflicht-Check):** 81.0% Erkennungsrate (6834/8434 Samples erkannt)

| # | Engine | Erkennungsrate | Erkannt / Gesehen |
|---|--------|----------------|-------------------|
| 1 | FireEye | 92.3% | 24/26 |
| 2 | MAX | 81.8% | 9/11 |
| 3 | Microsoft 🛡️ | 81.0% | 6834/8434 |
| 4 | McAfee-GW-Edition | 80.0% | 4/5 |
| 5 | ESET-NOD32 | 77.5% | 6536/8434 |
| 6 | Ad-Aware | 75.0% | 3/4 |
| 7 | Kaspersky | 74.9% | 6315/8433 |
| 8 | Google | 71.3% | 6010/8430 |
| 9 | Rising | 68.7% | 5791/8434 |
| 10 | Varist | 66.1% | 5569/8429 |
| 11 | Tencent | 65.0% | 5339/8208 |
| 12 | Avast | 64.7% | 5451/8430 |
| 13 | AVG | 64.7% | 5451/8429 |
| 14 | Tamiza | 62.1% | 87/140 |
| 15 | huorong | 61.1% | 5149/8425 |

## Betroffene Plattformen

| Plattform | Samples | Anteil |
|-----------|---------|--------|
| 🐧 Linux | 86 | 85.1% |
| 🪟 Windows | 12 | 11.9% |
| ❓ Unbekannt | 2 | 2.0% |
| 📦 Archiv | 1 | 1.0% |

## Infektionsvektoren

| Vektor | Samples | Anteil |
|--------|---------|--------|
| Unbekannt / nicht bestimmbar | 98 | 97.0% |
| Drive-By / Exploit-Kit | 2 | 2.0% |
| Trojanisierte Software | 1 | 1.0% |

## Herkunftsländer

| # | Land | Samples | Anteil |
|---|------|---------|--------|
| 1 | 🇩🇪 DE | 85 | 84.2% |
| 2 | 🇺🇸 US | 6 | 5.9% |
| 3 | 🇦🇹 AT | 3 | 3.0% |
| 4 | 🇳🇱 NL | 2 | 2.0% |
| 5 | 🌐 TH | 1 | 1.0% |
| 6 | 🇧🇷 BR | 1 | 1.0% |
| 7 | 🇪🇸 ES | 1 | 1.0% |
| 8 | 🇨🇦 CA | 1 | 1.0% |
| 9 | 🌐 Unbekannt | 1 | 1.0% |

## MITRE ATT&CK

> 62 von 101 Samples konnten auf MITRE-Techniken gemappt werden.

| Taktik | Betroffene Samples |
|--------|-------------------|
| Initial Access | 62 |
| Lateral Movement | 62 |

<details><summary>c2080f4fac777f94e584… – Mirai | 🔴 KRITISCH 84.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>b2fd164df1427fe07fe1… – Mirai | 🔴 KRITISCH 84.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>9e3a2cf79d356abdaa7a… – Mirai | 🔴 KRITISCH 84.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>6b611991f13fb1f198f0… – Mirai | 🔴 KRITISCH 84.4/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>
<details><summary>53819ae667b0f051466b… – Mirai | 🔴 KRITISCH 84.3/100</summary>

| Taktik | Technik | Name |
|--------|---------|------|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| Lateral Movement | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |

</details>

## VirusTotal

> **Farblogik:** 🔴 ROT = kaum erkannt (evasiv/gefährlich), 🟢 GRÜN = breit erkannt
> **VT-Fokus:** Windows Office (doc/docx/xls/xlsx), ELF (Linux), Windows-PE (exe/dll)

### [d7ad79ab0b33521eaee9…](https://bazaar.abuse.ch/sample/d7ad79ab0b33521eaee9830e2d402bc379d5359ed1394d5a3e98d48989ae25b7/)

- **Familie:** Mirai
- **Erkannt von:** 46 von 75 Engines (61.3%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Trojan.Linux.Mozi.21
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Trojan.Linux.Mozi.21`

**Erkennende Engines (46/75):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Trojan.Linux.Mozi.21` |
| AVG | `ELF:Agent-BCV [Trj]` |
| AhnLab-V3 | `Trojan/Linux.Truncpx.26372` |
| Antiy-AVL | `Trojan[Backdoor]/Linux.Mirai` |
| Arcabit | `Trojan.Linux.Mozi.21` |
| Avast | `ELF:Agent-BCV [Trj]` |
| Avast-Mobile | `ELF:Agent-BCV [Trj]` |
| Avira | `EXP/ELF.Mirai.O` |
| BitDefender 🛡️ | `Trojan.Linux.Mozi.21` |
| CTX | `elf.trojan.mozi` |
| ClamAV | `Unix.Trojan.Mirai-7100807-0` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.Mirai.10589` |
| ESET-NOD32 | `Linux/Mozi.A trojan` |
| Elastic | `Linux.Exploit.CVE.2017.17215` |
| Emsisoft | `Trojan.Linux.Mozi.21 (B)` |
| F-Secure | `Exploit.EXP/ELF.Mirai.O` |
| Fortinet | `ELF/Mirai.B!tr` |
| GData | `Trojan.Linux.Mozi.21` |
| Google | `Detected` |
| Gridinsoft | `Susp.U.XOREncoded.sd!yf` |
| Jiangmin | `Backdoor.Linux.fiyg` |
| Kaspersky | `HEUR:Trojan.Linux.Agent.nx` |
| Kingsoft | `Linux.Backdoor.elf.2050727` |
| Lionic | `Trojan.Linux.Mirai.K!c` |
| MaxSecure | `Trojan.Malware.121218.susgen` |
| McAfeeD | `ti!D7AD79AB0B33` |
| MicroWorld-eScan | `Trojan.Linux.Mozi.21` |
| Microsoft 🛡️ | `Backdoor:Linux/Mirai.I!xp` |
| Rising | `Backdoor.Mozi/Linux!1.10195 (CLASSIC)` |
| Sangfor | `Suspicious.Linux.Save.a` |
| SentinelOne | `Static AI - Malicious ELF` |
| Skyhigh | `GenericRXMO-QO!57C0E835B11E` |
| Sophos | `Mal/Generic-S` |
| Symantec | `Trojan.Gen.NPE` |
| Tencent | `Backdoor.Linux.Mirai.ck` |
| TrellixENS | `GenericRXMO-QO!57C0E835B11E` |
| TrendMicro | `Backdoor.Linux.MIRAI.USBLHI26` |
| TrendMicro-HouseCall | `Backdoor.Linux.MIRAI.USBLHI26` |
| VBA32 | `Trojan.Linux.Mirai` |
| VIPRE | `Trojan.Linux.Mozi.21` |
| Varist | `E32/Mozi.B` |
| VirIT | `Linux.Mirai.HFL` |
| Zillya | `Trojan.Mirai.Linux.74014` |
| alibabacloud | `DDoS:Linux/mozi.c18e083c` |
| huorong | `Trojan/Linux.Mirai.f` |

### [bdfdb907533201609500…](https://bazaar.abuse.ch/sample/bdfdb90753320160950020e4a0d6992f3d6e8edfe520f82040d0c42844d6f5d9/)

- **Familie:** Prometei
- **Erkannt von:** 32 von 74 Engines (43.2%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Trojan.Linux.Prometei.118
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Trojan.Linux.Prometei.118`

**Erkennende Engines (32/74):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Trojan.Linux.Prometei.118` |
| AVG | `ELF:Prometei-D [Trj]` |
| Antiy-AVL | `Trojan[Backdoor]/Linux.Prometei` |
| Arcabit | `Trojan.Linux.Prometei.118` |
| Avast | `ELF:Prometei-D [Trj]` |
| Avast-Mobile | `ELF:Prometei-B [Trj]` |
| Avira | `TR/LINUX.Prometei.D` |
| BitDefender 🛡️ | `Trojan.Linux.Prometei.118` |
| CTX | `elf.trojan.prometei` |
| ClamAV | `Unix.Trojan.Prometei-10045459-0` |
| Cynet | `Malicious (score: 99)` |
| DrWeb | `Linux.BackDoor.Prometei.12` |
| ESET-NOD32 | `Linux/Prometei.B trojan` |
| Elastic | `Linux.Hacktool.Flooder` |
| Emsisoft | `Trojan.Linux.Prometei.118 (B)` |
| F-Secure | `Trojan.TR/LINUX.Prometei.D` |
| Fortinet | `Linux/Prometei.B!tr` |
| GData | `Trojan.Linux.Prometei.118` |
| Google | `Detected` |
| Ikarus | `Trojan.Linux.Prometei` |
| Kaspersky | `HEUR:Backdoor.Linux.Prometei.a` |
| McAfeeD | `Trojan:Win/Prometei.P` |
| MicroWorld-eScan | `Trojan.Linux.Prometei.118` |
| Microsoft 🛡️ | `Trojan:Linux/CoinMiner.MK!MTB` |
| Rising | `Backdoor.Prometei/Linux!1.DBE7 (CLASSIC)` |
| SentinelOne | `Static AI - Malicious ELF` |
| Skyhigh | `Prometei!6A843DFD48D2` |
| Tamiza | `Backdoor:Linux/CoinMiner.T1` |
| Tencent | `Backdoor.Linux.Prometei.c` |
| VIPRE | `Trojan.Linux.Prometei.118` |
| Varist | `E64/PrometeiS.C` |
| huorong | `Trojan/Prometei.c` |

### [9052573ef6bc5a1d9b49…](https://bazaar.abuse.ch/sample/9052573ef6bc5a1d9b490ba350e6cc778e4b8e82507745437d68ce11fa237fba/) ⭐ **WOCHEN-SAMPLE**

- **Familie:** Tofsee
- **Erkannt von:** 32 von 73 Engines (43.8%)
- **Erkennungsqualität:** 🟠 MÄSSIG ERKANNT
- **Häufigster Name:** Trojan.GenericKD.82590750
- **VT-Reputation:** -11
- **Microsoft Defender:** ✓ **JA** – `Trojan.GenericKD.82590750`

**Erkennende Engines (32/73):**

| Engine | Erkannter Name |
|--------|----------------|
| ALYac | `Trojan.GenericKD.82590750` |
| APEX | `Malicious` |
| Antiy-AVL | `Trojan/Win32.Ravartar` |
| Arcabit | `Trojan.Generic.D4EC3C1E` |
| BitDefender 🛡️ | `Trojan.GenericKD.82590750` |
| CTX | `exe.trojan.generic` |
| CrowdStrike | `win/malicious_confidence_60% (W)` |
| DeepInstinct | `MALICIOUS` |
| ESET-NOD32 | `Generik.NCOIXEB trojan` |
| Elastic | `malicious (high confidence)` |
| Emsisoft | `Trojan.GenericKD.82590750 (B)` |
| GData | `Win32.Trojan.Agent.USJKU2` |
| Google | `Detected` |
| Gridinsoft | `Trojan.Win32.Agent.cl` |
| Ikarus | `Trojan.SuspectCRC` |
| Kingsoft | `Win32.Troj.ravartar.v` |
| Lionic | `Trojan.Win32.Ravartar.4!c` |
| McAfeeD | `ti!9052573EF6BC` |
| MicroWorld-eScan | `Trojan.GenericKD.82590750` |
| Microsoft 🛡️ | `Trojan:Win32/Ravartar!rfn` |
| Paloalto | `generic.ml` |
| Panda | `Trj/PhxBzA.A` |
| Rising | `Trojan.Undefined!8.1327C (CLOUD)` |
| Sangfor | `Trojan.Win32.Agent.Vxr9` |
| Skyhigh | `BehavesLike.Win32.ObfuscatedPoly.wz` |
| Sophos | `Mal/Generic-S` |
| Symantec | `Trojan.Gen.MBT` |
| TrellixENS | `Artemis!DF37B018C2AC` |
| TrendMicro-HouseCall | `Trojan.Win32.Gen.TL0101LH26ZY` |
| VIPRE | `Trojan.GenericKD.82590750` |
| Varist | `W32/ABTrojan.WEWW-7724` |
| alibabacloud | `Trojan:Win/Generik.NWXA!PC` |


## Top Tags

- **elf** (84×)
- **Mirai** (60×)
- **Torii** (58×)
- **Prometei** (9×)
- **exe** (7×)
- **cowrie** (6×)
- **honeypot** (6×)
- **ssh** (6×)
- **mozi** (4×)
- **hta** (4×)
- **sh** (2×)
- **mirai** (2×)
- **js** (2×)
- **rar** (1×)
- **dropper** (1×)

## Änderungen – 24h-Vergleich

- ↑ **Mirai** +34 (28→62)
- ↓ **unbekannt** -22 (49→27)
- ↑ **Prometei** +3 (6→9)
- neu: **WARDENStealer** (1)
- neu: **AgentTesla** (1)
- weg: **FunStealer** (war 10)

## Änderungen – 7d-Vergleich

- ↑ **Mirai** +38 (24→62)
- ↓ **unbekannt** -23 (50→27)
- ↑ **Prometei** +4 (5→9)
- neu: **AgentTesla** (1)
- weg: **VisionBot** (war 8)
- weg: **FunStealer** (war 3)

## Statistik

| Kennzahl | Wert |
|----------|------|
| Ø Dateigröße | 0.437 MB |
| σ Dateigröße | 1.111 MB |
| Ø Risiko-Score | 69.0/100 |
| Ø Klassifikations-Konfidenz | 75.4% |
| Samples mit VT | 3/101 |
| Samples mit MITRE | 62/101 |
| Eindeutige Familien | 6 |
| Eindeutige Tags | 27 |
| Unbekannte Familien | 2 (2.0%) |

## Neueste Samples

| Zeit (UTC) | SHA256 | Typ | Familie | Score | VT-Rate | Erkennungsqualität | Land |
|-----------|--------|-----|---------|-------|---------|-------------------|------|
| 08:35 | [bc6c25e2f92d…](https://bazaar.abuse.ch/sample/bc6c25e2f92d4e53af0f87ba3972c0f35b17afb6018db1e664d8396f6cee5a2a/) | `elf` | unbekannt | 43.3 | – | – | 🇩🇪DE |
| 08:33 | [18c13ba7d432…](https://bazaar.abuse.ch/sample/18c13ba7d432cd2aef955c0f1514de6ca4385bf06eed169764e5ebaa0655e642/) | `elf` | Prometei | 43.2 | – | – | 🇩🇪DE |
| 08:31 | [4c55513d496f…](https://bazaar.abuse.ch/sample/4c55513d496f183adb7d9a7d46a1056cf2ffaf96ed8d77a8347146a99b3bab2a/) | `elf` | Prometei | 43.2 | – | – | 🇩🇪DE |
| 08:31 | [c2080f4fac77…](https://bazaar.abuse.ch/sample/c2080f4fac777f94e584fe6468c8a821f7ddabf54d201561a86a0bd7d5aa0a81/) | `elf` | Mirai | 84.4 | – | – | 🇩🇪DE |
| 08:30 | [b2fd164df142…](https://bazaar.abuse.ch/sample/b2fd164df1427fe07fe19d451acf42e81a7668ef488beb3ce280027f36b76d88/) | `elf` | Mirai | 84.4 | – | – | 🇩🇪DE |

---
*Daten: [MalwareBazaar](https://bazaar.abuse.ch) × [VirusTotal](https://virustotal.com) — 23.12.2026 08:41 UTC*