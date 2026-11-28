# Testing Guide

Run:

```powershell
python -m pytest -q
```

The suite validates:

- employee and administrator authentication
- employee self-registration, login, employee-only role, and hashed password persistence
- logout
- password storage
- fixed-profile ownership
- administrator authorization
- CSRF rejection
- parameterized directory search
- XSS escaping
- live HTTP tests for all five modules
- evidence rows
- JSON and CSV export downloads
- privilege-escalation test restores the original vulnerable-demo role after execution
- localhost HTTP routes

The test suite uses isolated temporary SQLite files and does not reset the running application's databases.

For manual UI testing, use a desktop browser at 1280 px and mobile viewport widths below 680 px.
