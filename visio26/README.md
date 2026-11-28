# SENTINEL LAB

SENTINEL LAB is a localhost-only cybersecurity web application for demonstrating five vulnerabilities and validating their fixes across separate vulnerable and secured employee portals.

## Applications

| Application | URL | Purpose |
|---|---|---|
| Vulnerable employee portal | http://127.0.0.1:5000 | Intentionally vulnerable training environment |
| SENTINEL dashboard | http://127.0.0.1:5001 | Real HTTP security checks and evidence |
| Secured employee portal | http://127.0.0.1:5002 | Protected implementation |

## Quick start

```powershell
cd C:\xampp\htdocs\visio26
py -m pip install -r requirements.txt
py run_all.py
```

Or launch the complete XAMPP project folder with:

```powershell
.\start_sentinel.ps1
```

Open the three URLs above. Use `alice` / `Sentinel123!` for an employee and `admin` / `Sentinel123!` for an administrator.
The sign-in pages list the seeded demo usernames. Select **Create an employee account** to register your own username and password; self-registered accounts receive employee access, and their passwords are hashed in both databases.

For a one-click Windows launch, double-click `START-SENTINEL.bat`.

The SQLite databases are created and seeded automatically on first start. The `data/` folder in the submission package is intentionally empty so each demo starts with clean synthetic accounts and no previous scan history.

## Tests

```powershell
py -m pytest -q
```

The suite starts local test servers and validates authentication, authorization, hashing, CSRF, XSS escaping, HTTP vulnerability checks, evidence persistence, and exports.
