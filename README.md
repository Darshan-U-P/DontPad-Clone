# SECRET VAULT — Pure Python Private Digital Locker & Diary

A complete, responsive personal digital locker and date-based digital diary built **100% in Python** (**FastAPI + Jinja2 + CSS3 + SQLite (Python built-in sqlite3) + AES-256-GCM**) with **zero JavaScript and zero `node_modules`**.

---

## Features

- **Home Gate (Login + Create New Account + Recovery)**:
  - Immediately shows both **Login with Code** and **Create New Account** on the home page (`/`).
  - Multi-account isolation (`scrypt` salted password/PIN hashing, `HttpOnly` cookie sessions, brute-force lockout, and 24-character recovery key reset).
- **Encrypted Private File Storage**:
  - Chunked AES-256-GCM encryption at rest (`vault_storage/`), zero public file URLs, HTTP `Range` streaming for video/audio, inline previews (images, PDFs, text/code, `.docx`, `.zip`), and blocked executable extensions.
- **Date-Based Digital Diary & Calendar**:
  - Monthly interactive calendar + chronological timeline, automatic upload timestamps, manual diary date selection, and private date-linked diary notes.
- **Categories, Search, Backup & Restore**:
  - 10 default folders + custom folders, file moving, full-text & date-preset search (`Today`, `Yesterday`, `Last 7 Days`, `Last 30 Days`, custom range), favorites, pinned items, Trash with restore/permanent delete, Dark/Light mode, JSON metadata export, and full `.zip` backup & restore.

---

## Project Structure

```text
├── .env / .env.example
├── requirements.txt
├── README.md
├── app/
│   ├── __init__.py
│   ├── core.py                 # Config, scrypt auth, AES-256-GCM storage, helpers
│   ├── database.py             # SQLite / built-in sqlite3 persistence adapter
│   ├── main.py                 # FastAPI web routes & streaming endpoints
│   ├── static/style.css        # Dark/light glassmorphism theme & CSS animations
│   └── templates/              # Jinja2 HTML templates (10 pages)
└── tests/
    └── test_vault.py           # End-to-end pytest integration suite
```

---

## Commands to Run on Localhost (CMD / PowerShell)

```cmd
cd /d c:\Users\dhanu\OneDrive\Pictures\Desktop\Dontpad
python run.py
```

`run.py` starts SECRET VAULT at **http://127.0.0.1:8000**. SQLite is created automatically at `dontpad.sqlite3`; no database server is needed.

*(First time on a fresh machine, run `pip install -r requirements.txt` first.)*

---

## Run with Docker

```cmd
docker compose up --build -d
```

Open **http://localhost:8000** in your browser. PostgreSQL data (`postgres_data`) and encrypted files (`vault_storage`) are persisted in Docker volumes. Set `POSTGRES_PASSWORD` and `VAULT_SECRET_KEY` in `.env` before production use.

To stop the containers:
```cmd
docker compose down
```

---

## Run Tests

```powershell
pytest tests/test_vault.py -v
```


## SQLite configuration

DontPad-Clone uses Python's built-in `sqlite3` module. No database server, ORM, or database driver installation is required. The database is created automatically at the path configured by `SQLITE_DB_PATH` (default: `./dontpad.sqlite3`).

The application creates six tables: `vault_users`, `vault_sessions`, `vault_files`, `vault_categories`, `vault_notes`, and `vault_audit_logs`. Existing document-shaped records are stored as JSON text to preserve current application behavior.

When an account is created, the app also refreshes a private `data/accounts.json` registry containing each account's username, account ID, and creation date. The registry is ignored by Git and written with owner-only file permissions where supported. It deliberately does **not** contain plaintext PINs/passwords; authentication secrets remain salted `scrypt` hashes in SQLite. Set `ACCOUNT_REGISTRY_PATH` to change its location.

For Docker, the Compose file persists the SQLite database and encrypted files in named volumes.

**Vercel limitation:** Vercel Functions have ephemeral filesystems. A SQLite file written by a function is not durable or reliably shared between instances. SQLite is suitable for local development or a single persistent server with a mounted disk, but not as the production database for this Vercel deployment. Use a persistent external database if Vercel hosting is required.
