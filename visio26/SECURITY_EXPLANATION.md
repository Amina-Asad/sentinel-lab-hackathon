# Security Demonstrations

## V1 - SQL Injection

The vulnerable directory builds SQL with concatenated search input. An injected expression changes the query and exposes all records. The fixed portal uses SQLite placeholders and input-length limits.

## V2 - Authentication Bypass

The vulnerable login concatenates username and password into SQL. The payload `' OR 1=1 --` changes the authentication predicate. The fixed login verifies a Werkzeug password hash only after a parameterized lookup.

## V3 - Privilege Escalation

The vulnerable promotion route does not verify the current session role. The fixed route validates both the database-backed role and CSRF token.

## V4 - Insecure Direct Object Reference

The vulnerable profile route trusts an employee ID without ownership or administrator authorization. The fixed route allows an employee to view only their own record.

## V5 - Reflected XSS

The vulnerable reflection page marks payload input as safe HTML. The fixed Jinja template escapes it; security headers also reduce browser execution risk.

All three applications reject non-loopback clients.

Self-registered accounts are always assigned the `employee` role. Their passwords are hashed; the legacy plaintext demo credentials exist only to support the intentionally vulnerable authentication demonstration.
