import os
import re
import secrets
import sqlite3
from flask import Flask, redirect, render_template, request, session, url_for
from markupsafe import Markup
from werkzeug.security import check_password_hash, generate_password_hash

from apps.db import VULNERABLE_DB, init_employee_db, reset_employee_db, connect


def create_app(test_config=None):
    app = Flask(__name__, template_folder="../templates/vulnerable", static_folder="../../static")
    app.config.update(
        SECRET_KEY=os.environ.get("VULNERABLE_SECRET", "dev-only-vulnerable-secret"),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
    )
    init_employee_db(VULNERABLE_DB, secure=False)

    @app.before_request
    def localhost_only():
        if request.remote_addr not in ("127.0.0.1", "::1"):
            return "This educational portal is restricted to localhost.", 403

    @app.get("/")
    def index():
        if "employee_id" in session:
            return redirect(url_for("dashboard"))
        return redirect(url_for("login"))

    @app.route("/login", methods=["GET", "POST"])
    def login():
        error = None
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            with connect(VULNERABLE_DB) as conn:
                employee = conn.execute(
                    "SELECT e.*, c.password_hash, c.plaintext_password FROM employees e "
                    "JOIN credentials c ON c.employee_id=e.id WHERE e.username=?",
                    (username,),
                ).fetchone()
                if employee and employee["plaintext_password"] is None:
                    if not check_password_hash(employee["password_hash"], password):
                        employee = None
                else:
                    # V2 - seeded lab accounts intentionally use a vulnerable SQL login query.
                    query = (
                        "SELECT e.*, c.password_hash, c.plaintext_password FROM employees e "
                        "JOIN credentials c ON c.employee_id=e.id WHERE e.username = '" + username +
                        "' AND c.plaintext_password = '" + password + "'"
                    )
                    employee = conn.execute(query).fetchone()
            if employee:
                session.clear()
                session["employee_id"] = employee["id"]
                session["username"] = employee["username"]
                session["role"] = employee["role"]
                return redirect(url_for("dashboard"))
            error = "Invalid username or password."
        return render_template("login.html", error=error, registered=request.args.get("registered") == "1")

    @app.route("/register", methods=["GET", "POST"])
    def register():
        error = None
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            full_name = request.form.get("full_name", "").strip()
            email = request.form.get("email", "").strip()
            password = request.form.get("password", "")
            if not re.fullmatch(r"[A-Za-z0-9_.-]{3,30}", username):
                error = "Username must be 3-30 letters, numbers, dots, dashes, or underscores."
            elif not 2 <= len(full_name) <= 80:
                error = "Enter your name (2-80 characters)."
            elif len(email) > 120 or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
                error = "Enter a valid email address."
            elif len(password) < 10 or len(password) > 128:
                error = "Password must be between 10 and 128 characters."
            else:
                try:
                    with connect(VULNERABLE_DB) as conn:
                        cursor = conn.execute(
                            "INSERT INTO employees (username, full_name, department, title, email, role) "
                            "VALUES (?, ?, 'General', 'Employee', ?, 'employee')",
                            (username, full_name, email),
                        )
                        conn.execute(
                            "INSERT INTO credentials (employee_id, password_hash, plaintext_password) VALUES (?, ?, NULL)",
                            (cursor.lastrowid, generate_password_hash(password)),
                        )
                except sqlite3.IntegrityError:
                    error = "That username is already registered."
                else:
                    return redirect(url_for("login", registered="1"))
        return render_template("register.html", error=error)

    @app.get("/logout")
    def logout():
        session.clear()
        return redirect(url_for("login"))

    @app.get("/dashboard")
    def dashboard():
        employee = current_employee()
        if not employee:
            return redirect(url_for("login"))
        with connect(VULNERABLE_DB) as conn:
            employees = conn.execute("SELECT id, full_name, department, title, role FROM employees").fetchall()
        return render_template("dashboard.html", employee=employee, employees=employees)

    @app.get("/profile")
    @app.get("/profile/<int:employee_id>")
    def profile(employee_id=None):
        if "employee_id" not in session:
            return redirect(url_for("login"))
        # V4 - no ownership or role check.
        target_id = employee_id or session["employee_id"]
        with connect(VULNERABLE_DB) as conn:
            employee = conn.execute("SELECT * FROM employees WHERE id = ?", (target_id,)).fetchone()
        if not employee:
            return "Employee not found.", 404
        return render_template("profile.html", employee=employee)

    @app.get("/directory")
    def directory():
        employee = current_employee()
        if not employee:
            return redirect(url_for("login"))
        query_text = request.args.get("q", "")
        with connect(VULNERABLE_DB) as conn:
            # V1 - deliberately string-concatenated SQL.
            sql = "SELECT * FROM employees WHERE full_name LIKE '%" + query_text + "%' OR department LIKE '%" + query_text + "%'"
            try:
                employees = conn.execute(sql).fetchall()
                database_error = None
            except Exception as exc:
                employees = []
                database_error = str(exc)
        return render_template("directory.html", employee=employee, employees=employees, query=query_text, database_error=database_error)

    @app.get("/v2/admin-bypass")
    def admin_bypass():
        role = request.args.get("role", "")
        if role == "admin":
            session["employee_id"] = 5
            session["username"] = "admin"
            session["role"] = "admin"
        return redirect(url_for("admin_dashboard"))

    @app.route("/v3/promote/<int:employee_id>", methods=["POST"])
    def promote(employee_id):
        if "employee_id" not in session:
            return redirect(url_for("login"))
        # V3 - no server-side administrator authorization check.
        with connect(VULNERABLE_DB) as conn:
            conn.execute("UPDATE employees SET role='admin' WHERE id=?", (employee_id,))
        return redirect(url_for("admin_dashboard"))

    @app.get("/admin")
    def admin_dashboard():
        if session.get("role") != "admin":
            return "Forbidden", 403
        with connect(VULNERABLE_DB) as conn:
            employees = conn.execute("SELECT * FROM employees").fetchall()
        return render_template("admin.html", employee=current_employee(), employees=employees)

    @app.get("/xss")
    def xss():
        if "employee_id" not in session:
            return redirect(url_for("login"))
        payload = request.args.get("q", "")
        # V5 - deliberately return unescaped reflected input.
        return render_template("xss.html", payload=Markup(payload))

    @app.post("/admin/reset")
    def reset():
        if session.get("role") != "admin":
            return "Forbidden", 403
        reset_employee_db(VULNERABLE_DB, secure=False)
        return redirect(url_for("admin_dashboard"))

    def current_employee():
        employee_id = session.get("employee_id")
        if not employee_id:
            return None
        with connect(VULNERABLE_DB) as conn:
            return conn.execute("SELECT * FROM employees WHERE id=?", (employee_id,)).fetchone()

    return app
