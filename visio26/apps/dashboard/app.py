import csv
import io
import json
import os
from datetime import datetime, timezone

import requests
from flask import Flask, jsonify, redirect, render_template, request, send_file, url_for

from apps.db import DASHBOARD_DB, VULNERABLE_DB, init_dashboard_db, connect


VULNERABLE_URL = os.environ.get("VULNERABLE_URL", "http://127.0.0.1:5000")
FIXED_URL = os.environ.get("FIXED_URL", "http://127.0.0.1:5002")

MODULES = [
    {"id": "V1", "name": "SQL Injection", "risk": "Critical", "description": "Tests whether search input alters SQL query structure or exposes unintended records.", "target": "/directory?q=", "remediation": "Use parameterized queries and validate input length and form."},
    {"id": "V2", "name": "Authentication Bypass", "risk": "Critical", "description": "Tests whether crafted credentials can authenticate without valid credentials.", "target": "/login", "remediation": "Verify password hashes and reject malformed or injected credentials."},
    {"id": "V3", "name": "Privilege Escalation", "risk": "High", "description": "Tests whether an employee can promote or access administrator-only operations.", "target": "/v3/promote/:id", "remediation": "Perform server-side role checks and enforce CSRF protection."},
    {"id": "V4", "name": "Insecure Direct Object Reference", "risk": "High", "description": "Tests whether a profile identifier allows access to another employee's record.", "target": "/profile/:id", "remediation": "Verify ownership or administrator authorization for every object."},
    {"id": "V5", "name": "Reflected Cross-Site Scripting", "risk": "High", "description": "Tests whether attacker-controlled input is returned and executable in the browser.", "target": "/xss?q=", "remediation": "Escape user input automatically and apply a restrictive Content Security Policy."},
]


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def add_evidence(conn, run_id, evidence_type, data):
    conn.execute(
        "INSERT INTO evidence (test_run_id,evidence_type,evidence_data,created_at) VALUES (?, ?, ?, ?)",
        (run_id, evidence_type, json.dumps(data), utc_now()),
    )


def login_session(base_url, username="alice", password="Sentinel123!", timeout=5):
    session = requests.Session()
    response = session.get(base_url + "/login", timeout=timeout)
    data = {"username": username, "password": password}
    import re
    match = re.search(rb'name="csrf_token" value="([^"]+)"', response.content)
    if match:
        session.csrf_token = match.group(1).decode()
        data["csrf_token"] = session.csrf_token
    session.post(base_url + "/login", data=data, timeout=timeout)
    return session


def test_v1(timeout):
    session = login_session(VULNERABLE_URL)
    baseline = session.get(VULNERABLE_URL + "/directory", params={"q": "Alice"}, timeout=timeout)
    payload = "' OR 1=1 OR 1='"
    vulnerable = session.get(VULNERABLE_URL + "/directory", params={"q": payload}, timeout=timeout)
    fixed_session = login_session(FIXED_URL)
    fixed_injection = fixed_session.get(FIXED_URL + "/directory", params={"q": payload}, timeout=timeout)
    detected = vulnerable.status_code == 200 and "Employee directory" in vulnerable.text and vulnerable.text.count("sentinel.lab") >= 4
    fixed_safe = fixed_injection.status_code == 200 and "Alice Morgan" not in fixed_injection.text
    return detected, fixed_safe, {"payload": payload, "baseline_status": baseline.status_code, "vulnerable_status": vulnerable.status_code, "vulnerable_record_count_marker": vulnerable.text.count("@sentinel.lab"), "fixed_status": fixed_injection.status_code, "fixed_exposes_records": "Alice Morgan" in fixed_injection.text}


def test_v2(timeout):
    session = requests.Session()
    response = session.post(VULNERABLE_URL + "/login", data={"username": "' OR 1=1 --", "password": ""}, timeout=timeout, allow_redirects=False)
    vulnerable_detected = response.status_code in (302, 303)
    fixed_session = requests.Session()
    fixed_page = fixed_session.get(FIXED_URL + "/login", timeout=timeout)
    match = None
    import re
    match = re.search(rb'name="csrf_token" value="([^"]+)"', fixed_page.content)
    fixed_data = {"username": "' OR 1=1 --", "password": ""}
    if match:
        fixed_data["csrf_token"] = match.group(1).decode()
    fixed = fixed_session.post(FIXED_URL + "/login", data=fixed_data, timeout=timeout, allow_redirects=False)
    fixed_safe = fixed.status_code == 200 and "Invalid username" in fixed.text
    return vulnerable_detected, fixed_safe, {"payload": "' OR 1=1 --", "vulnerable_http_status": response.status_code, "fixed_http_status": fixed.status_code}


def test_v3(timeout):
    vulnerable_session = login_session(VULNERABLE_URL)
    with connect(VULNERABLE_DB) as conn:
        target = conn.execute("SELECT id, role FROM employees WHERE username='ben'").fetchone()
        if target and target["role"] != "employee":
            conn.execute("UPDATE employees SET role='employee' WHERE id=?", (target["id"],))
    target_id = target["id"] if target else 2
    response = None
    try:
        response = vulnerable_session.post(
            VULNERABLE_URL + f"/v3/promote/{target_id}",
            timeout=timeout,
            allow_redirects=False,
        )
        with connect(VULNERABLE_DB) as conn:
            promoted = conn.execute("SELECT role FROM employees WHERE id=?", (target_id,)).fetchone()
        detected = response.status_code in (302, 303) and promoted and promoted["role"] == "admin"
    finally:
        if target:
            with connect(VULNERABLE_DB) as conn:
                conn.execute("UPDATE employees SET role=? WHERE id=?", (target["role"], target_id))
    fixed_session = login_session(FIXED_URL)
    fixed = fixed_session.post(
        FIXED_URL + f"/admin/promote/{target_id}",
        headers={"X-CSRF-Token": getattr(fixed_session, "csrf_token", "")},
        timeout=timeout,
        allow_redirects=False,
    )
    fixed_safe = fixed.status_code in (403, 404)
    return detected, fixed_safe, {
        "vulnerable_http_status": response.status_code,
        "fixed_http_status": fixed.status_code,
        "target_employee_id": target_id,
        "action": "PROMOTE employee; original role restored",
    }


def test_v4(timeout):
    session = login_session(VULNERABLE_URL)
    response = session.get(VULNERABLE_URL + "/profile/5", timeout=timeout)
    detected = response.status_code == 200 and "Sam Rivera" in response.text
    fixed_session = login_session(FIXED_URL)
    fixed = fixed_session.get(FIXED_URL + "/profile/5", timeout=timeout)
    fixed_safe = fixed.status_code == 403
    return detected, fixed_safe, {"vulnerable_http_status": response.status_code, "fixed_http_status": fixed.status_code, "target_employee_id": 5}


def test_v5(timeout):
    payload = "<script>window.__sentinel=1</script>"
    vulnerable_session = login_session(VULNERABLE_URL)
    vulnerable = vulnerable_session.get(VULNERABLE_URL + "/xss", params={"q": payload}, timeout=timeout)
    fixed_session = login_session(FIXED_URL)
    fixed = fixed_session.get(FIXED_URL + "/xss", params={"q": payload}, timeout=timeout)
    detected = vulnerable.status_code == 200 and payload in vulnerable.text
    fixed_safe = payload not in fixed.text and "&lt;script&gt;" in fixed.text
    return detected, fixed_safe, {"payload_identifier": "SCRIPT_REFLECTION_1", "payload": payload, "vulnerable_http_status": vulnerable.status_code, "fixed_http_status": fixed.status_code}


TESTERS = {"V1": test_v1, "V2": test_v2, "V3": test_v3, "V4": test_v4, "V5": test_v5}


def create_app(test_config=None):
    app = Flask(__name__, template_folder="../templates/dashboard", static_folder="../../static")
    app.config.update(
        SECRET_KEY=os.environ.get("DASHBOARD_SECRET", "local-dashboard-secret"),
        JSON_SORT_KEYS=False,
    )
    init_dashboard_db()

    @app.before_request
    def localhost_only():
        if request.remote_addr not in ("127.0.0.1", "::1"):
            return "The security dashboard is restricted to localhost.", 403

    @app.after_request
    def security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        return response

    @app.get("/")
    def overview():
        with connect(DASHBOARD_DB) as conn:
            runs = conn.execute("SELECT * FROM test_runs ORDER BY id DESC LIMIT 12").fetchall()
            counts = conn.execute(
                "SELECT COUNT(*) total, COALESCE(SUM(CASE WHEN status='passed' THEN 1 ELSE 0 END),0) passed, "
                "COALESCE(SUM(CASE WHEN status='failed' THEN 1 ELSE 0 END),0) failed, "
                "COALESCE(SUM(CASE WHEN verdict='detected' THEN 1 ELSE 0 END),0) detected FROM test_runs"
            ).fetchone()
        latest = runs[0] if runs else None
        return render_template("overview.html", modules=MODULES, runs=runs, counts=counts, latest=latest)

    @app.get("/modules")
    def modules():
        return render_template("modules.html", modules=MODULES)

    @app.get("/results")
    def results():
        with connect(DASHBOARD_DB) as conn:
            runs = conn.execute("SELECT * FROM test_runs ORDER BY id DESC").fetchall()
        return render_template("results.html", runs=runs)

    @app.get("/api/results")
    def api_results():
        with connect(DASHBOARD_DB) as conn:
            rows = conn.execute("SELECT * FROM test_runs ORDER BY id DESC").fetchall()
        return jsonify([dict(row) for row in rows])

    @app.post("/api/run/<test_id>")
    def run_test(test_id):
        test_id = test_id.upper()
        if test_id not in TESTERS:
            return jsonify({"error": "Unknown test"}), 404
        started = utc_now()
        try:
            detected, fixed_safe, evidence = TESTERS[test_id](timeout=5)
            if detected and fixed_safe:
                status, verdict = "passed", "detected"
                detail = "The vulnerable application reproduced the issue; the fixed application resisted it."
            elif detected and not fixed_safe:
                status, verdict = "failed", "detected"
                detail = "The vulnerable issue was reproduced and the fixed application did not resist the test."
            elif not detected and fixed_safe:
                status, verdict = "inconclusive", "not_detected"
                detail = "The issue was not reproduced in the vulnerable target, so the before-and-after control result is inconclusive."
            else:
                status, verdict = "inconclusive", "inconclusive"
                detail = "Neither target produced sufficiently validated evidence."
        except requests.RequestException as exc:
            status, verdict = "failed", "test_error"
            detail = "Test execution could not complete: " + str(exc)
            evidence = {"error_type": type(exc).__name__}

        module = next(item for item in MODULES if item["id"] == test_id)
        completed = utc_now()
        with connect(DASHBOARD_DB) as conn:
            cursor = conn.execute(
                "INSERT INTO test_runs (test_id,target_kind,status,verdict,http_status,target_url,payload_identifier,detail,evidence,remediation,before_state,after_state,started_at,completed_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (test_id, "vulnerable+fixed", status, verdict, evidence.get("vulnerable_http_status", evidence.get("fixed_http_status", 0)),
                 VULNERABLE_URL + module["target"], evidence.get("payload_identifier", test_id), detail, json.dumps(evidence),
                 module["remediation"], "Vulnerable target", "Fixed target", started, completed),
            )
            run_id = cursor.lastrowid
            add_evidence(conn, run_id, "HTTP_RESPONSE_ANALYSIS", evidence)
        return jsonify({"test_id": test_id, "status": status, "verdict": verdict, "detail": detail, "evidence": evidence})

    @app.post("/api/run-all")
    def run_all():
        results = []
        for test_id in TESTERS:
            with app.test_client() as client:
                response = client.post("/api/run/" + test_id)
                results.append(response.get_json())
        return jsonify(results)

    @app.post("/api/reset")
    def reset_results():
        with connect(DASHBOARD_DB) as conn:
            conn.execute("DELETE FROM evidence")
            conn.execute("DELETE FROM test_runs")
        return jsonify({"reset": True})

    @app.get("/export/json")
    def export_json():
        with connect(DASHBOARD_DB) as conn:
            rows = [dict(row) for row in conn.execute("SELECT * FROM test_runs ORDER BY id DESC").fetchall()]
        output = io.BytesIO(json.dumps(rows, indent=2).encode("utf-8"))
        output.seek(0)
        return send_file(output, mimetype="application/json", as_attachment=True, download_name="sentinel-evidence.json")

    @app.get("/export/csv")
    def export_csv():
        with connect(DASHBOARD_DB) as conn:
            rows = conn.execute("SELECT * FROM test_runs ORDER BY id DESC").fetchall()
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["test_id","status","verdict","http_status","target_url","payload_identifier","detail","evidence","remediation","started_at","completed_at"])
        for row in rows:
            writer.writerow([row["test_id"], row["status"], row["verdict"], row["http_status"], row["target_url"], row["payload_identifier"], row["detail"], row["evidence"], row["remediation"], row["started_at"], row["completed_at"]])
        return send_file(io.BytesIO(output.getvalue().encode("utf-8")), mimetype="text/csv", as_attachment=True, download_name="sentinel-evidence.csv")

    return app
