# MalDive Pro 3.0

A defensive, educational static malware-triage dashboard built with Python and Streamlit.
Everything is static analysis: **uploaded files are never executed, unpacked or detonated.**

## Features
- **Real file-type detection** from magic bytes (PE, ELF, Mach-O, PDF, Office/OOXML, OLE, ZIP, LNK, scripts…),
  extension-mismatch, double-extension and right-to-left-override checks
- MD5 / SHA-1 / SHA-256 / SHA-512 hashes and **imphash** for PE files
- Entropy with an **entropy-over-file chart**
- ASCII **and UTF-16LE** string extraction with search/filter
- IOC extraction: URLs, public IPs, domains, e-mails, registry keys, file paths, checksum-validated Bitcoin
  addresses, with benign-noise filtering and **defanging**; CSV export
- **15 built-in detection rules mapped to MITRE ATT&CK** (injection, downloaders, PowerShell, persistence,
  credential access, anti-analysis, ransomware, macros, PDF active content, packers, LOLBins, …)
- **PE analysis**: sections (flags + entropy), RWX sections, packer section names, entry-point checks,
  overlay size, timestamp sanity, ASLR/DEP/CFG, signature-data presence, imports/exports, suspicious import groups
- **Transparent scoring**: every point in the score is listed with its reason and ATT&CK technique
- **YARA scanning** with a bundled pack of 16 rules (`rules/maldive_core.yar`), per-file compile isolation, matched-string
  offsets, and a **YARA Rules** page to validate, add, delete and test rules (YARA Lab)
- Local hash **blocklist** (`data/known_bad_hashes.txt`)
- Optional, opt-in **VirusTotal hash lookup** (sends only the SHA-256, never the file)
- Batch upload, local URL triage (does not visit the URL), SQLite history that stores full reports
- JSON, PDF and CSV exports

## Windows installation
1. Install Python 3.10 or newer from https://www.python.org/downloads/ (tick **Add Python to PATH**).
2. Extract this project ZIP and open the `MalDive-Pro-2` folder.
3. Click the File Explorer address bar, type `cmd`, press Enter, then run:

```bat
py -m venv venv
venv\Scripts\activate
py -m pip install --upgrade pip
pip install -r requirements.txt
streamlit run app.py
```

The dashboard opens at `http://localhost:8501`.

## Running the tests
```bat
python -m unittest discover -s tests -v
```

## YARA
`yara-python` is in `requirements.txt` (Windows wheels are available on PyPI; no compiler needed). Every `.yar`/`.yara`
file in `rules/` is applied to each analysed file. In your own rules, set metadata that MalDive understands:

```yara
rule My_Rule
{
    meta:
        description = "What it detects"
        severity = "high"          // info | low | medium | high | critical  -> 5 / 10 / 20 / 35 / 50 points
        mitre = "T1059.001,T1105"  // shown in the ATT&CK table
    strings:
        $a = "evil" nocase ascii wide
    condition:
        $a
}
```
The `filename` and `extension` external variables are available in conditions. Use the **YARA Lab** page to test a rule
against a sample before saving it. First-time check that the bundled rules compile on your machine:

```bat
python -c "import yara,glob; [yara.compile(filepath=f, externals={'filename':'','extension':''}) for f in glob.glob('rules/*.yar')]; print('all rules compile')"
```

## Optional features
- **VirusTotal:** set the `VT_API_KEY` environment variable or paste your key in the sidebar. Free keys are rate limited.
- **Blocklist:** add `hash  label` lines to `data/known_bad_hashes.txt`.

## Project layout
```
app.py                  Streamlit UI
maldive/filetype.py     magic-byte detection, masquerading checks
maldive/extract.py      entropy profile, ASCII/UTF-16 strings
maldive/iocs.py         IOC extraction + defanging
maldive/rules.py        built-in ATT&CK-mapped rules
maldive/yara_engine.py  YARA engine, rule manager, lab
maldive/pe_analysis.py  PE parsing and anomaly detection
maldive/analyzer.py     orchestration and scoring
maldive/intel.py        local blocklist, VirusTotal hash lookup
maldive/urlcheck.py     URL heuristics
maldive/storage.py      SQLite history
maldive/reporting.py    JSON / CSV / PDF reports
tests/                  unit tests
```

## Notes and limitations
- Risk scores are heuristic and educational, not a malware verdict; legitimate admin tools can score high.
- Content inside compressed or encrypted containers (including ZIP/Office internals) is not inspected.
- Large files: string, IOC and rule scanning cover the first 16 MB; uploads are limited to 50 MB.
- Use only files you own or are authorized to analyse, in an isolated lab environment. Never run an unknown sample.
- This project is not a replacement for endpoint protection or a professional malware sandbox.
