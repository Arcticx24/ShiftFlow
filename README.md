# ShiftFlow — Workforce Operations, Attendance & Leave Management System

**ShiftFlow** is a full-stack web application designed to streamline organizational attendance tracking, multi-tier leave approvals, holiday scheduling, and workforce administration. Built with **Python (Flask)** and **MySQL / TiDB Cloud**, it enforces strict Role-Based Access Control (RBAC), email OTP two-factor authentication, and automated email notifications.

---

## Key Features

### Authentication & Security
* **Two-Factor Sign-In (Email OTP):** Every login requires a time-limited 6-digit SHA-256 hashed verification code sent via SMTP.
* **Argon2 Password Hashing:** Secure credential storage with automatic legacy hash migration and strong-password policy enforcement.
* **Self-Service Password Recovery:** Time-bound, single-use reset tokens delivered securely via email.
* **CSRF & Session Protection:** Built-in CSRF token validation on all POST routes and `HttpOnly` / `SameSite` session cookies.

### Role-Based Access Control (4 Tiers)
* **Employee:** Daily check-in/check-out punch tracking, real-time shift progress monitoring, leave balance overview, leave application, and pending request cancellation.
* **Manager:** All employee capabilities plus team live attendance monitoring and approval/rejection authority for direct reports.
* **HR:** Organization-wide daily attendance visibility, leave approvals across employees and managers, and monthly CSV attendance report exports.
* **Admin (Owner):** Full system governance including staff onboarding (with automated credential emails), role/department/manager assignments, account activation/deactivation, company holiday management, and self-approved leave logging.

### Attendance & Leave Engine
* **Smart Punctuality Tracking:** Automatically classifies check-ins against the configured office start time (`09:30 AM` IST) as `Present` or `Late` and calculates live shift duration.
* **Working-Day Calculation:** Automatically excludes weekends and configured company holidays when computing requested leave days and validates against annual leave quotas (`Casual`, `Sick`, `Earned`) and overlapping dates.
* **Live Team Availability ("Who's Out"):** Displays approved absences for the current day and upcoming 7-day window.

---

## Tech Stack
* **Backend:** Python 3, Flask, Werkzeug (`ProxyFix`), Argon2 (`argon2-cffi`)
* **Database:** MySQL / TiDB Cloud Serverless (TLS-secured connection pooling via `mysql-connector-python`)
* **Frontend:** HTML5, CSS3, Jinja2 Templates
* **Notifications:** Python `smtplib` + `EmailMessage` (HTML + plain-text transactional emails)
* **Deployment:** Vercel Serverless Functions (`vercel.json`)

---

## Project Structure
```text
ShiftFlow/
├── app.py                  # Core Flask application, RBAC routes, DB schema & SMTP mailer
├── index.html              # Responsive multi-view Jinja2 frontend template
├── vercel.json             # Vercel serverless routing configuration
├── requirements.txt        # Production Python dependencies
└── static/
    ├── style.css           # Application stylesheet
    ├── shiftflow-logo.png  # Brand logo (web & transactional emails)
    └── shiftflow-logo.svg  # Scalable vector brand mark
