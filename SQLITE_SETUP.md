# SQLite setup (fresh install)

DontPad-Clone uses Python's built-in `sqlite3` module. No MongoDB, PostgreSQL, database server, ORM, or database driver is required.

## Local run

```bash
python -m pip install -r requirements.txt
cp .env.example .env
python run.py
```

The database is created automatically at `SQLITE_DB_PATH` (default `./dontpad.sqlite3`). The six application tables are created on first startup. This is a fresh install; existing MongoDB or PostgreSQL data is not imported.

## Docker

```bash
docker compose up --build -d
```

SQLite data and encrypted files are persisted in Docker named volumes.

## Tests

```bash
pytest tests/test_vault.py -v
```

The end-to-end suite uses an isolated SQLite database in its temporary test directory.

## Vercel deployment warning

SQLite stores data in a local file. Vercel Function filesystems are ephemeral and may be isolated between function instances, so a local SQLite file is not a reliable persistent database on Vercel. SQLite is suitable for local development or a single persistent server with a mounted disk. For a production Vercel deployment, use a hosted database with persistent storage and a separate persistent file-storage adapter.
