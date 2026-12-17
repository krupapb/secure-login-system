# Secure Login System

A beginner-friendly, security-focused authentication web application built with **Python Flask**, **SQLite**, **Werkzeug**, and **HTML/CSS/JavaScript**.

## Features

- **User Registration**: Register with username, email, and password (with confirmation and server-side validation).
- **Duplicate Prevention**: Prevents duplicate usernames and email addresses.
- **Secure Password Hashing**: Uses `werkzeug.security.generate_password_hash` and `check_password_hash` (never stores plain-text passwords).
- **SQL Injection Protection**: All SQLite queries use parameterized placeholders (`?`).
- **CSRF Protection**: Every `POST` form (register, login, logout) validates a per-session CSRF token using constant-time comparison.
- **Secure Session & Cookie Settings**: `HttpOnly`, `SameSite=Lax`, and `Secure` (enabled automatically when `FLASK_ENV=production`).
- **Login Abuse Protection**: Temporarily rate-limits repeated failed login attempts (5 attempts per 5-minute window).
- **Protected Dashboard**: `/dashboard` requires an active authenticated session and never exposes password hashes.
- **Responsive UI**: Clean, mobile-friendly interface with dismissible alerts and password visibility toggles.

## Project Structure

```text
secure-login-system/
├── app.py
├── requirements.txt
├── .env.example
├── .gitignore
├── README.md
├── instance/               # Local SQLite database (ignored by Git)
├── static/
│   ├── css/style.css
│   └── js/main.js
├── templates/
│   ├── base.html
│   ├── register.html
│   ├── login.html
│   └── dashboard.html
└── tests/
    └── test_app.py
```

## Installation & Setup

1. **Create and activate a virtual environment**

   On Windows (PowerShell):
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```

   On macOS/Linux:
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   ```

2. **Install dependencies**

   ```bash
   pip install -r requirements.txt
   ```

3. **Configure environment variables (optional for local dev)**

   Copy `.env.example` to `.env` and set your own `FLASK_SECRET_KEY`:
   ```bash
   python -c "import secrets; print(secrets.token_hex(32))"
   ```
   If `FLASK_SECRET_KEY` is not set in development, `app.py` generates a random key per run.

## Running the Application

```bash
python app.py
```

Open your browser and visit `http://127.0.0.1:5000`.

## Running Tests

```bash
pytest -v
```

## Production Security Notes

- Always set `FLASK_ENV=production` and a strong, persistent `FLASK_SECRET_KEY` in your environment.
- Serve the application behind HTTPS (e.g., Nginx/Caddy + Gunicorn/Waitress) so `SESSION_COOKIE_SECURE=True` works as intended.
- Never commit `.env` or `instance/` to version control.
