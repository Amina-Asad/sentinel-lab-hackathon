
import os
import re
import secrets
import sqlite3

from flask import Flask, abort, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from apps.db import FIXED_DB, init_employee_db, reset_employee_db, connect


def create_app(test_config=None):
    app = Flask(
        __name__,
        template_folder="../templates/fixed",
        static_folder="../../static"
    )

    app.config.update(
        SECRET_KEY=os.environ.get("FIXED_SECRET", secrets.token_hex(32)),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=True,
        PERMANENT_SESSION_LIFETIME=1800,
    )

    if test_config:
        app.config.update(test_config)

    init_employee_db(FIXED_DB, secure=True)

    @app.after_request
    def security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src https://fonts.gstatic.com; "
            "img-src 'self' data:"
        )
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.before_request
    def csrf_protection():
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            token = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")

            if (
                not session.get("csrf_token")
                or not secrets.compare_digest(token or "", session["csrf_token"])
            ):
                abort(403)

    @app.context_processor
    def csrf_context():
        if "csrf_token" not in session:
            session["csrf_token"] = secrets.token_hex(32)

        return {"csrf_token": session["csrf_token"]}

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

            if not username or len(username) > 80:
                error = "Enter a valid username."
            else:
                with connect(FIXED_DB) as conn:
                    row = conn.execute(
                        """
                        SELECT e.*, c.password_hash
                        FROM employees e
                        JOIN credentials c ON c.employee_id = e.id
                        WHERE e.username = ?
                        """,
                        (username,),
                    ).fetchone()

                if row and check_password_hash(row["password_hash"], password):
                    session.clear()
                    session["employee_id"] = row["id"]
                    session["username"] = row["username"]
                    session["role"] = row["role"]
                    session["csrf_token"] = secrets.token_hex(32)

                    return redirect(url_for("dashboard"))

                error = "Invalid username or password."

        return render_template(
            "login.html",
            error=error,
            registered=request.args.get("registered") == "1"
        )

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

            elif len(email) > 120 or not re.fullmatch(
                r"[^@\s]+@[^@\s]+\.[^@\s]+", email
            ):
                error = "Enter a valid email address."

            elif len(password) < 10 or len(password) > 128:
                error = "Password must be between 10 and 128 characters."

            else:
                try:
                    with connect(FIXED_DB) as conn:
                        conn.execute(
                            """
                            INSERT INTO employees
                            (username, full_name, department, title, email, role)
                            VALUES (?, ?, 'General', 'Employee', ?, 'employee')
                            """,
                            (username, full_name, email),
                        )

                        employee_id = conn.execute(
                            "SELECT id FROM employees WHERE username = ?",
                            (username,)
                        ).fetchone()["id"]

                        conn.execute(
                            """
                            INSERT INTO credentials
                            (employee_id, password_hash, plaintext_password)
                            VALUES (?, ?, NULL)
                            """,
                            (employee_id, generate_password_hash(password)),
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

    def current_employee():
        employee_id = session.get("employee_id")

        if not employee_id:
            return None

        with connect(FIXED_DB) as conn:
            return conn.execute(
                "SELECT * FROM employees WHERE id = ?",
                (employee_id,)
            ).fetchone()

    @app.get("/dashboard")
    def dashboard():
        employee = current_employee()

        if not employee:
            return redirect(url_for("login"))

        with connect(FIXED_DB) as conn:
            employees = conn.execute(
                """
                SELECT id, full_name, department, title, role
                FROM employees
                """
            ).fetchall()

        return render_template(
            "dashboard.html",
            employee=employee,
            employees=employees
        )

    @app.get("/profile")
    @app.get("/profile/<int:employee_id>")
    def profile(employee_id=None):
        employee = current_employee()

        if not employee:
            return redirect(url_for("login"))

        target_id = employee_id if employee_id is not None else employee["id"]

        if employee["role"] != "admin" and target_id != employee["id"]:
            abort(403)

        with connect(FIXED_DB) as conn:
            target = conn.execute(
                "SELECT * FROM employees WHERE id = ?",
                (target_id,)
            ).fetchone()

        if not target:
            abort(404)

        return render_template("profile.html", employee=target)

    @app.get("/directory")
    def directory():
        employee = current_employee()

        if not employee:
            return redirect(url_for("login"))

        query_text = request.args.get("q", "").strip()

        if len(query_text) > 100:
            abort(400)

        with connect(FIXED_DB) as conn:
            employees = conn.execute(
                """
                SELECT * FROM employees
                WHERE full_name LIKE ? OR department LIKE ?
                """,
                (f"%{query_text}%", f"%{query_text}%"),
            ).fetchall()

        return render_template(
            "directory.html",
            employee=employee,
            employees=employees,
            query=query_text
        )

    @app.route("/admin/promote/<int:employee_id>", methods=["POST"])
    def promote(employee_id):
        employee = current_employee()

        if not employee or employee["role"] != "admin":
            abort(403)

        with connect(FIXED_DB) as conn:
            conn.execute(
                "UPDATE employees SET role = 'admin' WHERE id = ?",
                (employee_id,)
            )

        return redirect(url_for("admin_dashboard"))

    @app.get("/admin")
    def admin_dashboard():
        employee = current_employee()

        if not employee:
            return redirect(url_for("login"))

        if employee["role"] != "admin":
            abort(403)

        with connect(FIXED_DB) as conn:
            employees = conn.execute(
                "SELECT * FROM employees"
            ).fetchall()

        return render_template(
            "admin.html",
            employee=employee,
            employees=employees
        )

    @app.get("/xss")
    def xss():
        employee = current_employee()

        if not employee:
            return redirect(url_for("login"))

        payload = request.args.get("q", "")[:500]

        return render_template("xss.html", payload=payload)

    @app.post("/admin/reset")
    def reset():
        employee = current_employee()

        if not employee or employee["role"] != "admin":
            abort(403)

        reset_employee_db(FIXED_DB, secure=True)

        return redirect(url_for("admin_dashboard"))

    return app


# Gunicorn needs this application variable.
app = create_app()
