# PostgreSQL fresh-install conversion

This branch replaces MongoDB/PyMongo with PostgreSQL through SQLAlchemy 2.x and psycopg 3. It is a **fresh-install** conversion: it does not read, import, or migrate MongoDB data.

## Data layout

The app's current document-shaped records are stored in six PostgreSQL tables:

- `vault_users`
- `vault_sessions`
- `vault_files`
- `vault_categories`
- `vault_notes`
- `vault_audit_logs`

Each table has a 24-character text primary key and a JSONB `document` column. The adapter preserves the existing domain shape, nested settings, and route behavior while changing the database engine. This is a PostgreSQL JSONB compatibility schema, not a normalized relational redesign. Query filtering currently occurs in the Python adapter after loading a collection; for larger datasets, the next iteration should move frequently used predicates, ordering, pagination, and constraints into SQL columns/expressions and add targeted indexes.

## Local setup

1. Copy `.env.example` to `.env`.
2. Set a strong `VAULT_SECRET_KEY` and a local `POSTGRES_PASSWORD` in `.env`.
3. Start the database and app:

```bash
docker compose up --build -d
```

The Compose service exposes PostgreSQL on localhost:5432 and creates database/user `secret_vault`. The app container receives its internal connection URL automatically.

To run the app directly on the host, install dependencies and use:

```bash
python -m pip install -r requirements.txt
python run.py
```

In this case `DATABASE_URL` must point to a reachable PostgreSQL server, for example `postgresql+psycopg://secret_vault:YOUR_PASSWORD@localhost:5432/secret_vault`.

## Tests

The end-to-end test suite uses the PostgreSQL database configured in `DATABASE_URL` and clears the six application tables before and after the run:

```bash
pytest tests/test_vault.py -v
```

Run tests against a dedicated test database if you need to protect development data.

## Vercel

Configure a managed PostgreSQL database and add its **pooled** connection string as `DATABASE_URL` in Vercel Production and Preview. Also configure `VAULT_SECRET_KEY` and `COOKIE_SECURE=true`. The database tables are created automatically when the application first connects.

Do not use the local Compose URL in Vercel.

## Important production limitation

This branch only converts the database. The file storage adapter is still the existing local AES-256-GCM implementation. Vercel's function filesystem is ephemeral, so the app is **not production-ready on Vercel for persistent vault files** until the private Vercel Blob adapter is implemented. Blob store connection/environment variables do not make the Python app use Blob automatically.
