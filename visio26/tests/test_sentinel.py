import threading
from pathlib import Path

import pytest
from werkzeug.serving import make_server

from apps.db import (
    VULNERABLE_DB,
    FIXED_DB,
    DASHBOARD_DB,
    reset_employee_db,
    init_dashboard_db,
    connect,
)
from apps.vulnerable.app import create_app as create_vulnerable
from apps.fixed.app import create_app as create_fixed
from apps.dashboard.app import create_app as create_dashboard


@pytest.fixture(scope="session", autouse=True)
def isolate_test_databases(tmp_path_factory):
    import apps.db as db_module
    import apps.vulnerable.app as vulnerable_module
    import apps.fixed.app as fixed_module
    import apps.dashboard.app as dashboard_module

    original_paths = {
        "VULNERABLE_DB": db_module.VULNERABLE_DB,
        "FIXED_DB": db_module.FIXED_DB,
        "DASHBOARD_DB": db_module.DASHBOARD_DB,
    }
    test_data = tmp_path_factory.mktemp("sentinel-test-data")
    paths = {name: Path(test_data) / filename for name, filename in (
        ("VULNERABLE_DB", "vulnerable.db"),
        ("FIXED_DB", "fixed.db"),
        ("DASHBOARD_DB", "dashboard.db"),
    )}
    db_module.VULNERABLE_DB = paths["VULNERABLE_DB"]
    db_module.FIXED_DB = paths["FIXED_DB"]
    db_module.DASHBOARD_DB = paths["DASHBOARD_DB"]
    vulnerable_module.VULNERABLE_DB = paths["VULNERABLE_DB"]
    fixed_module.FIXED_DB = paths["FIXED_DB"]
    dashboard_module.DASHBOARD_DB = paths["DASHBOARD_DB"]
    dashboard_module.VULNERABLE_DB = paths["VULNERABLE_DB"]
    globals().update(paths)
    yield
    for name, original in original_paths.items():
        setattr(db_module, name, original)
        globals()[name] = original


@pytest.fixture(scope="session")
def live_apps():
    reset_employee_db(VULNERABLE_DB, secure=False)
    reset_employee_db(FIXED_DB, secure=True)
    init_dashboard_db(DASHBOARD_DB)
    with connect(DASHBOARD_DB) as conn:
        conn.execute("DELETE FROM evidence")
        conn.execute("DELETE FROM test_runs")
    servers = []
    threads = []
    for app, port in (
        (create_vulnerable(), 5100),
        (create_fixed(), 5102),
        (create_dashboard(), 5101),
    ):
        server = make_server("127.0.0.1", port, app, threaded=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        servers.append(server)
        threads.append(thread)
    yield {
        "vulnerable": "http://127.0.0.1:5100",
        "fixed": "http://127.0.0.1:5102",
        "dashboard": "http://127.0.0.1:5101",
    }
    for server in servers:
        server.shutdown()


def test_employee_login_and_logout():
    app = create_vulnerable()
    client = app.test_client()
    response = client.post("/login", data={"username": "alice", "password": "Sentinel123!"}, follow_redirects=False)
    assert response.status_code == 302
    assert client.get("/dashboard").status_code == 200
    assert client.get("/logout").status_code == 302
    assert client.get("/dashboard").status_code == 302


def test_admin_login_and_reset():
    app = create_vulnerable()
    client = app.test_client()
    assert client.post("/login", data={"username": "admin", "password": "Sentinel123!"}, follow_redirects=False).status_code == 302
    assert client.get("/admin").status_code == 200
    assert client.post("/admin/reset").status_code == 302


def test_fixed_password_hash_and_login():
    reset_employee_db(FIXED_DB, secure=True)
    with connect(FIXED_DB) as conn:
        row = conn.execute(
            "SELECT c.password_hash, c.plaintext_password FROM credentials c "
            "JOIN employees e ON e.id=c.employee_id WHERE e.username='alice'"
        ).fetchone()
    assert row["password_hash"].startswith(("scrypt:", "pbkdf2:", "argon2:", "sha256:"))
    assert row["plaintext_password"] is None
    client = create_fixed().test_client()
    page = client.get("/login")
    assert page.status_code == 200
    token = page.text.split('name="csrf_token" value="', 1)[1].split('"', 1)[0]
    response = client.post("/login", data={"username": "alice", "password": "Sentinel123!", "csrf_token": token})
    assert response.status_code == 302


def test_employee_self_registration_both_portals():
    for app_factory, db_path, is_fixed in (
        (create_fixed, FIXED_DB, True),
        (create_vulnerable, VULNERABLE_DB, False),
    ):
        reset_employee_db(db_path, secure=is_fixed)
        client = app_factory().test_client()
        page = client.get("/register")
        form = {
            "username": "new.person",
            "full_name": "New Person",
            "email": "new.person@example.test",
            "password": "OwnPassword123!",
        }
        if is_fixed:
            form["csrf_token"] = page.text.split('name="csrf_token" value="', 1)[1].split('"', 1)[0]
        assert client.post("/register", data=form).status_code == 302
        response = client.post(
            "/login",
            data={
                "username": form["username"],
                "password": form["password"],
                **({"csrf_token": client.get("/login").text.split('name="csrf_token" value="', 1)[1].split('"', 1)[0]} if is_fixed else {}),
            },
            follow_redirects=False,
        )
        assert response.status_code == 302
        with connect(db_path) as conn:
            row = conn.execute(
                "SELECT e.role, c.password_hash, c.plaintext_password FROM employees e "
                "JOIN credentials c ON c.employee_id=e.id WHERE e.username=?",
                (form["username"],),
            ).fetchone()
        assert row["role"] == "employee"
        assert row["password_hash"]
        assert row["plaintext_password"] is None


def test_fixed_csrf_idor_privilege_and_xss_controls():
    reset_employee_db(FIXED_DB, secure=True)
    app = create_fixed()
    client = app.test_client()
    page = client.get("/login")
    token = page.text.split('name="csrf_token" value="', 1)[1].split('"', 1)[0]
    client.post("/login", data={"username": "alice", "password": "Sentinel123!", "csrf_token": token})
    assert client.get("/profile/5").status_code == 403
    assert client.post("/admin/promote/2").status_code == 403
    response = client.get("/xss?q=<script>alert(1)</script>")
    assert b"<script>" not in response.data
    assert b"&lt;script&gt;" in response.data
    page = client.get("/login")
    token = page.text.split('name="csrf_token" value="', 1)[1].split('"', 1)[0]
    assert client.post("/admin/promote/2", data={"csrf_token": "wrong"}).status_code == 403


def test_parameterized_fixed_directory_and_headers():
    app = create_fixed()
    client = app.test_client()
    page = client.get("/login")
    token = page.text.split('name="csrf_token" value="', 1)[1].split('"', 1)[0]
    client.post("/login", data={"username": "alice", "password": "Sentinel123!", "csrf_token": token})
    response = client.get("/directory?q=' OR 1=1 OR 1='")
    assert response.status_code == 200
    assert b"Alice Morgan" not in response.data
    assert response.headers["X-Frame-Options"] == "DENY"
    assert "Content-Security-Policy" in response.headers


def test_vulnerable_and_fixed_isolated(live_apps):
    vulnerable = create_vulnerable().test_client()
    assert vulnerable.post("/login", data={"username": "' OR 1=1 --", "password": ""}, follow_redirects=False).status_code == 302
    fixed = create_fixed().test_client()
    assert fixed.get("/profile/5").status_code == 302


def test_run_all_and_evidence_storage(live_apps):
    import apps.dashboard.app as dashboard_module
    dashboard_module.VULNERABLE_URL = live_apps["vulnerable"]
    dashboard_module.FIXED_URL = live_apps["fixed"]
    reset_employee_db(VULNERABLE_DB, secure=False)
    reset_employee_db(FIXED_DB, secure=True)
    init_dashboard_db(DASHBOARD_DB)
    client = create_dashboard().test_client()
    response = client.post("/api/run-all")
    assert response.status_code == 200
    results = response.get_json()
    assert len(results) == 5
    with connect(DASHBOARD_DB) as conn:
        assert conn.execute("SELECT COUNT(*) FROM test_runs").fetchone()[0] == 5
        assert conn.execute("SELECT COUNT(*) FROM evidence").fetchone()[0] == 5
    with connect(VULNERABLE_DB) as conn:
        assert conn.execute("SELECT role FROM employees WHERE username='ben'").fetchone()["role"] == "employee"


@pytest.mark.parametrize("extension", ["json", "csv"])
def test_exports(extension, live_apps):
    client = create_dashboard().test_client()
    response = client.get("/export/" + extension)
    assert response.status_code == 200
    assert "Content-Disposition" in response.headers
    assert ".json" in response.headers["Content-Disposition"] if extension == "json" else ".csv" in response.headers["Content-Disposition"]
