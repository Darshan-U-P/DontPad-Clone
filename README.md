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


## Database configuration

DontPad-Clone keeps its document-shaped collection interface and supports two database modes:

- **Local development:** Python's built-in `sqlite3`, stored at `SQLITE_DB_PATH` (default: `./dontpad.sqlite3`).
- **Vercel production:** Turso Cloud using the pure-Python `turso_serverless` DB-API driver over HTTP.

Set both `TURSO_DATABASE_URL` and `TURSO_AUTH_TOKEN` in Vercel Project Settings → Environment Variables (Production and Preview). The app creates its six collection tables automatically on first connection. If Vercel is detected and Turso credentials are missing, startup fails with a clear configuration error instead of silently using an ephemeral `/tmp` database.

For local development, leave the Turso variables unset and use the standard-library SQLite database. Install dependencies with `pip install -r requirements.txt`.

### Vercel deployment

1. Create a Turso database in the Turso dashboard or CLI.
2. Generate a database auth token.
3. Add `TURSO_DATABASE_URL` and `TURSO_AUTH_TOKEN` to the Vercel project for Production and Preview.
4. Redeploy the project.
5. Verify `/api/health` reports `"status": "ok"` and `"database": "turso"`.

**Important:** This database change makes accounts, sessions, notes, and file metadata persistent across Vercel function instances. The encrypted file payload adapter is still local in this revision; for durable file uploads on Vercel, configure a persistent object-storage adapter such as Vercel Blob before using uploads in production. Files previously written to Vercel `/tmp` are not migrated by this change.

