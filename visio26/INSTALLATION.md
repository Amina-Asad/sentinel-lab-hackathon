# Installation

Requirements:

- Windows
- Python 3.10 or newer
- PowerShell

From the project directory:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python run_all.py
```

Stop the applications with `Ctrl+C`.

Ports 5000, 5001, and 5002 must be free and available only on the loopback adapter.
