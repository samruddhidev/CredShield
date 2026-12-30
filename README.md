# CredShield

**Catch the leak before the push.**

CredShield is a local-first secret detection tool that helps developers identify potential exposed credentials in source code and configuration files before committing code. Scan a pasted snippet, uploaded files, or a local file or folder from the Streamlit dashboard. A Git pre-commit hook can also check staged files and block a commit when it finds a potential exposure.

CredShield uses pattern matching and entropy as heuristic signals. It does not contact external APIs, and it does not automatically edit or delete source files.

## Features

- Scan source code pasted into the dashboard.
- Upload and scan multiple files in memory.
- Scan a local file or folder with the advanced path scanner.
- Detect common API keys, passwords, tokens, private-key markers, credential assignments, and suspicious high-entropy strings.
- Review findings with redacted excerpts, line numbers, severity, and confidence.
- Get beginner-friendly explanations and remediation guidance.
- See a per-file status summary, including files with findings, clean files, and files skipped or failed.
- Download filtered findings as JSON or CSV and view a text report summary.
- Run a Git pre-commit hook that scans staged content and blocks commits when supported files contain detected potential exposures.

## Installation and setup

In Windows PowerShell, open the project directory and create a virtual environment:

```powershell
cd C:\path\to\CredShield
python -m venv venv
.\venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

If PowerShell does not recognize `python`, install Python 3 and make sure it is available on `PATH`. The dashboard dependencies, including Streamlit, are listed in `requirements.txt`.

## How to use

Start the dashboard from the project root:

```powershell
streamlit run app.py
```

Streamlit opens CredShield in your browser. The dashboard provides three scan workflows:

### Paste code

Open **Paste Code**, choose a language label, paste a snippet, and select **Scan pasted code**. The language selector is descriptive; all options use the same local detector. Pasted text is scanned in memory and is not written to disk.

### Upload files

Open **Upload Files**, choose one or more supported source or configuration files, then select **Scan for exposed secrets**. Uploads are scanned in memory. The dashboard reports a status for each submitted file so skipped or unreadable files are not presented as clean.

### Advanced path scanning

Expand **Advanced scanning**, enter a path to a local file or folder, and select **Scan local path**. Folder scans are recursive and bounded by file-count and byte-size limits. Common generated and version-control directories are skipped.

### Review findings and reports

Findings show a file or source label, line number, credential type, risk level, confidence, a redacted excerpt, and remediation guidance. Use the severity and credential-type filters to narrow the findings. The JSON and CSV buttons download the currently filtered findings; the expandable text report summarizes the scan results. Reports contain redacted excerpts only.

## Git pre-commit hook

The hook scans supported source and configuration files that are staged for commit. It reads the staged Git index version of each file, so unstaged working-tree edits are not scanned. Deleted files are ignored, unsupported staged items are skipped, and supported staged files that cannot be read safely block the commit. The hook reports file paths, line numbers, and finding types without printing matched credential values. It does not modify source files.

Python 3 must be available on `PATH`. The launcher uses `python` when available and falls back to `py -3`.

Configure the hook from the CredShield project root in the repository where you want it active. Git Bash must be installed for these instructions.

### Windows with Git Bash

```bash
git config core.hooksPath hooks
chmod +x hooks/pre-commit
```

### Windows with PowerShell

```powershell
git config core.hooksPath hooks
bash -c "chmod +x hooks/pre-commit"
```

For an external repository, configure `core.hooksPath` to CredShield's hooks directory. For example, from the external repository in PowerShell:

```powershell
git config core.hooksPath "C:/path/to/CredShield/hooks"
```

The hook locates its Python helper relative to the launcher, so it can run from that external hooks directory. The configuration is local to the repository. To disable the hook for that repository:

```powershell
git config --unset core.hooksPath
```

## Project structure

```text
CredShield/
|-- app.py                       # Streamlit dashboard
|-- requirements.txt             # Python dependencies
|-- scanner/
|   |-- detector.py              # Credential pattern detection and redaction
|   |-- entropy.py               # Entropy-based supporting checks
|   |-- file_scanner.py          # Bounded local file and folder scanning
|   |-- reporter.py              # Redacted report and summary formatting
|   `-- upload_scanner.py        # In-memory pasted-code and upload scanning
|-- hooks/
|   |-- pre-commit               # Git hook launcher
|   `-- credshield_pre_commit.py # Staged Git content scanner
|-- tests/                       # Pytest regression and security tests
`-- sample_files/                # Safe and deliberately vulnerable demo samples
```

## Security and limitations

- Scanning is performed locally; CredShield does not require an external API or send source code to an external service.
- Findings are heuristic indicators. A finding does not prove that a detected value is a real or valid credential.
- A clean scan does not guarantee that a file contains no secrets. Patterns, formats, encodings, and context can vary.
- CredShield does not automatically delete, rewrite, or otherwise modify scanned source files.
- Displayed findings and generated reports use redacted excerpts. Treat the source file itself as sensitive if it may contain a real credential, and rotate any credential that may have been exposed.
- The Git hook checks supported staged files only and applies scanner file-count and size limits. Unsupported files are skipped.

