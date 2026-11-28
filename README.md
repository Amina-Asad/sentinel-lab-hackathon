# SENTINEL — Web Security Assessment Platform

## Project Overview

SENTINEL is a web security project developed for the Visio Spark 2026 Cyber Security Competition.

It demonstrates common web application vulnerabilities, provides a browser-based security testing dashboard, and presents a secured employee portal with security protections.

## Application Links

### 1. Secured Employee Portal — Public Demo

**Live Demo:** https://landing-both-maroon.ngrok-free.dev

This is the secured version of the employee portal. Judges can open this link to explore the application.

### 2. Vulnerable Employee Portal — Local Demo

**Local URL:** http://127.0.0.1:5000

This application intentionally demonstrates security vulnerabilities for educational and testing purposes.

It is kept local and is not exposed to the public internet.

### 3. SENTINEL Security Testing Dashboard — Local Demo

**Local URL:** http://127.0.0.1:5001

The dashboard provides security testing functionality for assessing the employee portal and displaying test results.

It is kept local for safe operation.

## How to Run the Complete Project

### Requirements

- Python 3
- Flask
- Required packages from `requirements.txt`

### Installation

Open PowerShell in the project folder and run:

```bash
pip install -r requirements.txt
```

### Start all applications

Run:

```bash
python run_all.py
```

The applications will be available at:

| Application | Address |
|---|---|
| Vulnerable Portal | http://127.0.0.1:5000 |
| Security Dashboard | http://127.0.0.1:5001 |
| Secured Portal | http://127.0.0.1:5002 |

## Security Features

The secured application demonstrates protections including:

- Parameterized SQL queries
- Secure authentication
- Password hashing
- Server-side role authorization
- Profile access control
- Cross-site scripting protection
- CSRF protection
- Security response headers

## Project Structure

```text
visio26/
├── apps/
│   ├── dashboard/
│   ├── fixed/
│   ├── vulnerable/
│   ├── templates/
│   ├── db.py
│   └── __init__.py
├── data/
├── evidence/
├── static/
├── tests/
├── requirements.txt
├── run_all.py
├── START-SENTINEL.bat
└── README.md
```

## Important Demonstration Notes

- The public link provides access to the secured employee portal only.
- The vulnerable portal and security testing dashboard are intentionally restricted to local access.
- Judges can run the complete project locally using the instructions above.
- The public demo requires the project computer and ngrok tunnel to remain online.

## Competition Submission

This project includes the vulnerable application, secured application, security testing dashboard, test suite, evidence, and documentation.

**Project:** SENTINEL — Web Security Assessment Platform  
**Competition:** Visio Spark 2026 Cyber Security Competition
