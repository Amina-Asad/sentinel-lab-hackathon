# Architecture

SENTINEL LAB contains three independent Flask applications:

- `apps/vulnerable/app.py`: intentionally vulnerable portal on port 5000.
- `apps/fixed/app.py`: hardened employee portal on port 5002.
- `apps/dashboard/app.py`: HTTP test runner and evidence dashboard on port 5001.

SQLite databases are stored in `data/`:

- `vulnerable.db`: plaintext demo credentials for the vulnerable application only.
- `fixed.db`: Werkzeug password hashes.
- `dashboard.db`: test runs and evidence records.

The applications share employee seed data and database helpers in `apps/db.py`. Templates, CSS, and JavaScript are separate so the dashboard and employee experiences remain distinct.
