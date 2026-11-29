# MalDive Pro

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

## Installation (Windows)
1. Clone the repository
- git clone YOUR_GITHUB_REPOSITORY_URL
- cd MalDive-Pro-2
2. Create a virtual environment
```bat
python -m venv .venv
```
3. Activate the environment
```bat
.venv\Scripts\activate
```
4. Install dependencies
```bat
pip install -r requirements.txt
```
5. Configure the VirusTotal API key
- Create a .env file in the project directory:
- VT_API_KEY=your_api_key_here
- Never upload your actual .env file or API key to GitHub.
6. Run the application
```bat
streamlit run app.py
```
## YARA Rules
MalDive Pro uses custom YARA rules to identify suspicious patterns and indicators in analysed files.
The rules are maintained separately in the project’s rules directory.
## Limitations
- The project primarily performs static analysis.
- Static indicators and heuristic matches do not confirm that a file is malicious.
- YARA detection depends on the available rules.
- VirusTotal results depend on API availability and service limitations.
- Quarantine functionality is simulated and does not represent actual system-level isolation.
- The project does not perform full dynamic malware analysis or sandbox execution.
## Project Purpose
MalDive Pro 2.0 was developed as a practical cybersecurity project to explore static malware analysis, threat intelligence integration, rule-based detection and URL threat triage through an interactive dashboard.
## Author
Developed as a cybersecurity portfolio project
