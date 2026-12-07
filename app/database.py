"""SQLite persistence for DontPad-Clone.

Uses Python's built-in sqlite3 module; no database server or third-party ORM required.
The collection facade preserves the existing document-shaped application interface.
"""
from __future__ import annotations

import copy
import json
import os
import re
import secrets
import sqlite3
import threading
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable, Optional


class ObjectId(str):
    """24-hex identifier compatible with existing application URLs."""
    def __new__(cls, value: Optional[str] = None):
        value = value or secrets.token_hex(12)
        if not cls.is_valid(value):
            raise ValueError("Invalid object id")
        return str.__new__(cls, value.lower())

    @staticmethod
    def is_valid(value: Any) -> bool:
        return isinstance(value, (str, ObjectId)) and bool(re.fullmatch(r"[0-9a-fA-F]{24}", str(value)))


def _encode(value: Any) -> Any:
    if isinstance(value, datetime):
        return {"__dontpad_datetime__": value.isoformat()}
    if isinstance(value, dict):
        return {str(k): _encode(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_encode(v) for v in value]
    if isinstance(value, ObjectId):
        return str(value)
    return value


def _decode(value: Any) -> Any:
    if isinstance(value, dict):
        if set(value) == {"__dontpad_datetime__"}:
            return datetime.fromisoformat(value["__dontpad_datetime__"])
        return {k: _decode(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_decode(v) for v in value]
    return value


_MISSING = object()


def _path(document: dict, dotted: str) -> Any:
    value: Any = document
    for part in dotted.split("."):
        if not isinstance(value, dict) or part not in value:
            return _MISSING
        value = value[part]
    return value


def _equal(actual: Any, expected: Any) -> bool:
    return str(actual) == str(expected) if isinstance(actual, ObjectId) or isinstance(expected, ObjectId) else actual == expected


def _condition(actual: Any, condition: Any) -> bool:
    if not isinstance(condition, dict) or not any(str(k).startswith("$") for k in condition):
        return actual is not _MISSING and _equal(actual, condition)
    for op, expected in condition.items():
        if op == "$ne":
            if actual is not _MISSING and _equal(actual, expected): return False
        elif op == "$eq":
            if actual is _MISSING or not _equal(actual, expected): return False
        elif op == "$in":
            if actual is _MISSING or not any(_equal(actual, item) for item in expected): return False
        elif op == "$nin":
            if actual is not _MISSING and any(_equal(actual, item) for item in expected): return False
        elif op == "$exists":
            if (actual is not _MISSING) != bool(expected): return False
        elif op in ("$gte", "$lte", "$gt", "$lt"):
            if actual is _MISSING or actual is None: return False
            right = expected
            if isinstance(actual, datetime) and isinstance(right, str):
                try: right = datetime.fromisoformat(right)
                except ValueError: pass
            try:
                if op == "$gte" and not actual >= right: return False
                if op == "$lte" and not actual <= right: return False
                if op == "$gt" and not actual > right: return False
                if op == "$lt" and not actual < right: return False
            except TypeError:
                return False
        elif op == "$regex":
            if actual is _MISSING or actual is None: return False
            if not re.search(str(expected), str(actual), re.IGNORECASE if condition.get("$options") == "i" else 0): return False
        elif op == "$options":
            continue
        else:
            raise NotImplementedError(f"Unsupported query operator: {op}")
    return True


def _matches(document: dict, query: Optional[dict]) -> bool:
    for key, expected in (query or {}).items():
        if key == "$or":
            if not any(_matches(document, item) for item in expected): return False
        elif key == "$and":
            if not all(_matches(document, item) for item in expected): return False
        elif not _condition(_path(document, key), expected):
            return False
    return True


def _set_path(document: dict, dotted: str, value: Any) -> None:
    parts = dotted.split(".")
    target = document
    for part in parts[:-1]:
        target = target.setdefault(part, {})
    target[parts[-1]] = value


class InsertOneResult:
    def __init__(self, inserted_id: ObjectId): self.inserted_id = inserted_id


class UpdateResult:
    def __init__(self, matched: int, modified: int):
        self.matched_count, self.modified_count = matched, modified


class DeleteResult:
    def __init__(self, deleted: int): self.deleted_count = deleted


class Cursor:
    def __init__(self, docs: Iterable[dict]): self.docs = list(docs)

    def sort(self, key_or_list, direction: int = 1):
        fields = key_or_list if isinstance(key_or_list, list) else [(key_or_list, direction)]
        def sortable(value):
            if value is _MISSING: return (0, 0, "")
            if value is None: return (1, 0, "")
            if isinstance(value, datetime): return (1, 1, value.isoformat())
            if isinstance(value, (int, float, bool)): return (1, 2, float(value))
            return (1, 3, str(value))
        for key, order in reversed(fields):
            self.docs.sort(key=lambda d: sortable(_path(d, key)), reverse=order < 0)
        return self

    def limit(self, count: int):
        self.docs = self.docs[:count]
        return self

    def __iter__(self): return iter(self.docs)
    def __len__(self): return len(self.docs)


class Collection:
    def __init__(self, manager: "DatabaseManager", name: str):
        self.manager, self.name = manager, name
        self.table = f"vault_{name}"

    def _all(self) -> list[dict]:
        with self.manager.connection() as conn:
            rows = conn.execute(f'SELECT document FROM "{self.table}"').fetchall()
        return [_decode(json.loads(row["document"])) for row in rows]

    def find_one(self, query: Optional[dict] = None):
        return next((doc for doc in self._all() if _matches(doc, query)), None)

    def find(self, query: Optional[dict] = None):
        return Cursor(doc for doc in self._all() if _matches(doc, query))

    def insert_one(self, document: dict):
        doc = copy.deepcopy(document)
        doc.setdefault("_id", ObjectId())
        doc["_id"] = str(doc["_id"])
        payload = json.dumps(_encode(doc), separators=(",", ":"), ensure_ascii=False)
        with self.manager.connection() as conn:
            conn.execute(f'INSERT INTO "{self.table}" (id, document) VALUES (?, ?)', (doc["_id"], payload))
        return InsertOneResult(ObjectId(doc["_id"]))

    def update_one(self, query: dict, changes: dict): return self._update(query, changes, False)
    def update_many(self, query: dict, changes: dict): return self._update(query, changes, True)

    def _update(self, query: dict, changes: dict, many: bool):
        docs = [d for d in self._all() if _matches(d, query)]
        if not many: docs = docs[:1]
        modified = 0
        with self.manager.connection() as conn:
            for doc in docs:
                before = copy.deepcopy(doc)
                for op, values in changes.items():
                    if op == "$set":
                        for name, value in values.items(): _set_path(doc, name, value)
                    elif op == "$inc":
                        for name, value in values.items():
                            old = _path(doc, name)
                            _set_path(doc, name, (0 if old is _MISSING else old) + value)
                    elif op == "$unset":
                        for name in values:
                            parts = name.split(".")
                            target = doc
                            for part in parts[:-1]: target = target.get(part, {})
                            if isinstance(target, dict): target.pop(parts[-1], None)
                    else:
                        raise NotImplementedError(f"Unsupported update operator: {op}")
                if doc != before:
                    payload = json.dumps(_encode(doc), separators=(",", ":"), ensure_ascii=False)
                    conn.execute(f'UPDATE "{self.table}" SET document=? WHERE id=?', (payload, str(doc["_id"])))
                    modified += 1
        return UpdateResult(len(docs), modified)

    def delete_one(self, query: dict): return self._delete(query, False)
    def delete_many(self, query: dict): return self._delete(query, True)

    def _delete(self, query: dict, many: bool):
        docs = [d for d in self._all() if _matches(d, query)]
        if not many: docs = docs[:1]
        ids = [str(d["_id"]) for d in docs]
        if ids:
            placeholders = ",".join("?" for _ in ids)
            with self.manager.connection() as conn:
                conn.execute(f'DELETE FROM "{self.table}" WHERE id IN ({placeholders})', ids)
        return DeleteResult(len(ids))

    def count_documents(self, query: Optional[dict] = None):
        return sum(1 for doc in self._all() if _matches(doc, query))

    def aggregate(self, pipeline: list[dict]):
        docs = self._all()
        for stage in pipeline:
            if "$match" in stage:
                docs = [d for d in docs if _matches(d, stage["$match"])]
            elif "$group" in stage:
                spec, grouped = stage["$group"], {}
                for doc in docs:
                    expr = spec.get("_id")
                    key = _path(doc, expr[1:]) if isinstance(expr, str) and expr.startswith("$") else expr
                    if key is _MISSING: key = None
                    row = grouped.setdefault(key, {"_id": key})
                    for name, agg in spec.items():
                        if name == "_id": continue
                        if "$sum" in agg:
                            val = agg["$sum"]
                            amount = _path(doc, val[1:]) if isinstance(val, str) and val.startswith("$") else val
                            row[name] = row.get(name, 0) + (0 if amount is _MISSING or amount is None else amount)
                docs = list(grouped.values())
            elif "$sort" in stage:
                for key, order in reversed(list(stage["$sort"].items())):
                    docs.sort(key=lambda d: str(d.get(key, "")), reverse=order < 0)
            elif "$limit" in stage:
                docs = docs[:int(stage["$limit"])]
            else:
                raise NotImplementedError(f"Unsupported aggregation stage: {next(iter(stage))}")
        return Cursor(docs)


class Database:
    COLLECTIONS = ("users", "sessions", "files", "categories", "notes", "audit_logs")

    def __init__(self, manager: "DatabaseManager"):
        self.manager = manager
        self._collections = {name: Collection(manager, name) for name in self.COLLECTIONS}

    def __getattr__(self, name: str):
        if name in self._collections: return self._collections[name]
        raise AttributeError(name)

    def __getitem__(self, name: str): return self._collections[name]

    def command(self, name: str):
        if name != "ping": raise ValueError("Only ping is supported")
        with self.manager.connection() as conn: conn.execute("SELECT 1").fetchone()
        return {"ok": 1}


class DatabaseManager:
    """Persistent database manager.

    Local development keeps using sqlite3. Vercel must use a remote Turso
    database; /tmp is deliberately never used as a production data store.
    """

    def __init__(self):
        self.db: Optional[Database] = None
        self._local = threading.local()
        self.path: Optional[str] = None
        self.remote = False

    def _remote_config(self):
        url = os.getenv("TURSO_DATABASE_URL", "").strip()
        token = os.getenv("TURSO_AUTH_TOKEN", "").strip()
        if bool(url) != bool(token):
            raise RuntimeError(
                "Both TURSO_DATABASE_URL and TURSO_AUTH_TOKEN must be configured."
            )
        if os.getenv("VERCEL") and not (url and token):
            raise RuntimeError(
                "Persistent database is not configured. Add TURSO_DATABASE_URL "
                "and TURSO_AUTH_TOKEN in Vercel Project Settings → Environment Variables. "
                "The app will not use ephemeral /tmp storage for accounts."
            )
        return url, token

    def connect(self) -> Database:
        if self.db is not None:
            return self.db

        url, token = self._remote_config()
        self.remote = bool(url and token)
        if not self.remote:
            raw_path = os.getenv("SQLITE_DB_PATH", "./dontpad.sqlite3")
            if raw_path == ":memory:":
                self.path = raw_path
            else:
                path = Path(raw_path).expanduser()
                if not path.is_absolute():
                    path = Path(__file__).resolve().parent.parent / path
                path.parent.mkdir(parents=True, exist_ok=True)
                self.path = str(path)

        with self.connection() as conn:
            if not self.remote and self.path != ":memory:":
                conn.execute("PRAGMA journal_mode=WAL")
                conn.execute("PRAGMA synchronous=NORMAL")
            for name in Database.COLLECTIONS:
                conn.execute(
                    f'CREATE TABLE IF NOT EXISTS "vault_{name}" '
                    '(id TEXT PRIMARY KEY, document TEXT NOT NULL)'
                )
        self.db = Database(self)
        return self.db

    def connection(self):
        url, token = self._remote_config()
        if url and token:
            try:
                import libsql
            except ImportError as exc:
                raise RuntimeError(
                    "The libsql package is required for Turso. Install requirements.txt."
                ) from exc
            conn = libsql.connect(database=url, auth_token=token)
            return _RemoteConnectionContext(conn)

        raw_path = os.getenv("SQLITE_DB_PATH", "./dontpad.sqlite3")
        if not self.path:
            if raw_path == ":memory:":
                self.path = raw_path
            else:
                path = Path(raw_path).expanduser()
                if not path.is_absolute():
                    path = Path(__file__).resolve().parent.parent / path
                path.parent.mkdir(parents=True, exist_ok=True)
                self.path = str(path)
        conn = sqlite3.connect(self.path, timeout=30, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=30000")
        return _ConnectionContext(conn)

    def get_db(self) -> Database:
        return self.connect() if self.db is None else self.db

    def ping(self) -> bool:
        try:
            self.get_db().command("ping")
            return True
        except Exception:
            return False

    def close(self):
        self.db = None
        self.path = None
        self.remote = False


class _RemoteRow:
    """sqlite3.Row-compatible access for libsql result tuples."""

    def __init__(self, columns, values):
        self._columns = [item[0] for item in (columns or [])]
        self._values = tuple(values)

    def __getitem__(self, key):
        if isinstance(key, str):
            return self._values[self._columns.index(key)]
        return self._values[key]


class _RemoteCursor:
    def __init__(self, cursor):
        self._cursor = cursor
        self.description = getattr(cursor, "description", None)

    def fetchone(self):
        row = self._cursor.fetchone()
        return None if row is None else _RemoteRow(self.description, row)

    def fetchall(self):
        return [_RemoteRow(self.description, row) for row in self._cursor.fetchall()]


class _RemoteConnection:
    def __init__(self, conn):
        self._conn = conn

    def execute(self, sql, parameters=()):
        return _RemoteCursor(self._conn.execute(sql, parameters))

    def commit(self):
        self._conn.commit()

    def rollback(self):
        self._conn.rollback()

    def close(self):
        self._conn.close()


class _RemoteConnectionContext:
    def __init__(self, conn):
        self.conn = _RemoteConnection(conn)

    def __enter__(self):
        return self.conn

    def __exit__(self, exc_type, exc, tb):
        try:
            if exc_type is None:
                self.conn.commit()
            else:
                self.conn.rollback()
        finally:
            self.conn.close()

db_manager = DatabaseManager()


def get_db() -> Database:
    return db_manager.get_db()
