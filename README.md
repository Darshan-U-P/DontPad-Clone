# SECRET VAULT — Pure Python Private Digital Locker & Diary

A complete, responsive personal digital locker and date-based digital diary built **100% in Python** (**FastAPI + Jinja2 + CSS3 + PostgreSQL (JSONB) + AES-256-GCM**) with **zero JavaScript and zero `node_modules`**.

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
│   ├── database.py             # PostgreSQL / SQLAlchemy JSONB persistence adapter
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

`run.py` starts SECRET VAULT at **http://127.0.0.1:8000**. PostgreSQL must be running and configured through `DATABASE_URL`.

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


## PostgreSQL configuration

The fresh-install backend uses PostgreSQL as its only database. It creates these PostgreSQL tables on first connection:

- `vault_users`
- `vault_sessions`
- `vault_files`
- `vault_categories`
- `vault_notes`
- `vault_audit_logs`

Each table stores the existing application document in a PostgreSQL `JSONB` column. This preserves nested settings and audit metadata while moving persistence off MongoDB. It is a compatibility-oriented PostgreSQL schema, not yet a fully normalized relational redesign.

Set `DATABASE_URL` to a PostgreSQL connection string. For Vercel, use a managed PostgreSQL provider and its pooled connection URL where available. Add `DATABASE_URL`, `VAULT_SECRET_KEY`, and `COOKIE_SECURE=true` to the Vercel Production and Preview environments.

**Deployment limitation:** file bytes still use the existing local encrypted-storage adapter. Vercel's filesystem is ephemeral, so do not use this branch for a production vault until the separate private Vercel Blob storage adapter is implemented and tested. Connecting a Blob store in Vercel does not automatically move file storage.
