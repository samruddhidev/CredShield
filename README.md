# 🛡️ CredShield

### Catch the leak before the push.

## 🚀 Live Demo

[**Try CredShield Live**](https://kufkxfpjqkfgspha4xviuv.streamlit.app/)

Try secret detection directly in your browser without installing anything.

CredShield is a **local-first secret detection tool** that helps developers identify potential exposed credentials in source code before they reach a Git repository.

It scans pasted code, uploaded files, local files and folders, and Git staged changes. It also provides a Git pre-commit hook to help prevent accidental credential exposure.

![Python](https://img.shields.io/badge/Python-3.11-blue?logo=python)
![Streamlit](https://img.shields.io/badge/Streamlit-Dashboard-FF4B4B?logo=streamlit)
![Tests](https://img.shields.io/badge/Tests-69%20Passed-brightgreen?logo=pytest)
![Security](https://img.shields.io/badge/Scanning-Local--First-success)

---

## 🖥️ Dashboard Preview

![CredShield Dashboard](screenshots/dashboard.png)

## 🚀 Features

| Feature | Description |
|---|---|
| 📝 Paste Code | Scan code snippets directly through the dashboard |
| 📂 File Upload | Scan multiple uploaded files |
| 🔍 Path Scanning | Scan local files and directories |
| 🔐 Secret Detection | Identify potential API keys, passwords and other credentials |
| 🚨 Risk Analysis | Classify findings by severity and confidence |
| 🛡️ Secret Redaction | Mask detected values in displayed findings and reports |
| 📊 Reports | Export findings in JSON and CSV formats, with a text report summary |
| 🪝 Git Protection | Block commits containing detected exposures through a pre-commit hook |

## ⚙️ Tech Stack

- **Language:** Python
- **Frontend:** Streamlit
- **Detection:** Pattern-based matching and entropy analysis
- **Testing:** Pytest
- **Version Control:** Git and GitHub

## 🛠️ Installation and Setup

### 1. Clone the repository

```bash
git clone https://github.com/samruddhidev/CredShield.git
cd CredShield
```

### 2. Create a virtual environment

```bash
python -m venv venv
```

### 3. Activate the virtual environment

**Windows PowerShell:**

```powershell
.\venv\Scripts\Activate.ps1
```

### 4. Install dependencies

```bash
python -m pip install -r requirements.txt
```

### 5. Run CredShield

```bash
python -m streamlit run app.py
```

The dashboard will open in your browser.

## 🔍 Scanning Workflows

CredShield supports three main scanning workflows:

### 1. Paste Code

- Paste a code snippet into the dashboard.
- Select the relevant programming language.
- Run the scan.
- Review potential exposures and remediation guidance.

### 2. Upload Files

- Upload one or multiple supported files.
- Scan their contents in memory.
- Review findings and per-file scan statuses.

### 3. Scan Local Paths

- Enter a local file or directory path.
- Scan supported files within the configured limits.
- Review detected exposures and export reports.

## 🧪 Demo Files

CredShield includes two sample Python files to help users understand how its detection works.

- **`demo_vulnerable.py`** – Contains synthetic credential-like values to demonstrate potential secret detection.
- **`demo_safe.py`** – Contains ordinary Python code to demonstrate a clean scan.

You can scan both files through the dashboard and compare the results.

**Note:** The credentials in `demo_vulnerable.py` are fake test values only. Never use real credentials in demonstration files.

## 🪝 Git Pre-Commit Protection

CredShield includes a Git pre-commit hook that scans staged changes before a commit is created.

**How it works:**

1. A developer stages files using Git.
2. The hook scans supported staged file contents.
3. If potential credential exposure is detected, the commit is blocked.
4. If no findings are detected, the commit can proceed.

### Configure the hook

From the root of the CredShield repository, configure Git to use its hooks folder. This setting applies to the CredShield repository only:

```bash
git config core.hooksPath hooks
```

Make sure the hook is executable in environments that require executable permissions.

To disable this configuration later:

```bash
git config --unset core.hooksPath
```

## 🧪 Testing

CredShield uses Pytest for automated testing.

Run the complete test suite:

```bash
python -m pytest -v
```

**Latest test result:**

```text
69 passed
```

The test suite covers detection logic, entropy analysis, file scanning, upload scanning, report generation, and Git pre-commit protection.

## 📁 Project Structure

```text
CredShield/
|-- app.py
|-- requirements.txt
|-- README.md
|-- .gitignore
|-- demo_safe.py
|-- demo_vulnerable.py
|-- .streamlit/
|   `-- config.toml
|-- hooks/
|   |-- pre-commit
|   `-- credshield_pre_commit.py
|-- scanner/
|   |-- __init__.py
|   |-- detector.py
|   |-- entropy.py
|   |-- file_scanner.py
|   |-- reporter.py
|   `-- upload_scanner.py
|-- sample_files/
|   |-- safe_code.py
|   |-- vulnerable_code.py
|   `-- vulnerable_javascript.js
`-- tests/
    |-- test_detector.py
    |-- test_entropy.py
    |-- test_file_scanner.py
    |-- test_pasted_code.py
    |-- test_pre_commit.py
    |-- test_reporter.py
    `-- test_upload_scanner.py
```

## 🔒 Security and Limitations

- CredShield performs scanning locally and does not rely on external APIs.
- Detected values are redacted in findings and generated reports.
- Detection is heuristic-based. A finding does not prove that a credential is valid.
- A clean scan does not guarantee that a file is free from secrets.
- Detection depends on supported file types, scanning limits, encoding, and detection patterns.
- CredShield does not automatically modify or delete source files.
- If a real credential is exposed, revoke or rotate it immediately.

## 🎯 Project Goal

CredShield aims to make secure coding practices easier by helping developers catch accidental credential exposure before pushing code to a repository.

**Catch the leak before the push.** 🔐

---

*Built with Python, Streamlit, and a focus on developer security.*