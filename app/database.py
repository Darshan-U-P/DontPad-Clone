"""PostgreSQL-backed document collections used by the existing vault domain layer.

The application keeps its current document-shaped domain records during this migration,
but PostgreSQL is the sole database. JSONB keeps nested settings/audit details intact.
"""
from __future__ import annotations

import copy
import json
import os
import re
import secrets
from datetime import datetime
from typing import Any, Iterable, Optional

from sqlalchemy import Column, MetaData, String, Table, create_engine, delete, insert, select, update, func
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.engine import Engine


class ObjectId(str):
    """Small 24-hex identifier compatible with the app's existing URL IDs."""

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


def _path(document: dict, dotted: str) -> Any:
    value: Any = document
    for part in dotted.split("."):
        if not isinstance(value, dict) or part not in value:
            return _MISSING
        value = value[part]
    return value


_MISSING = object()


def _scalar_equal(actual: Any, expected: Any) -> bool:
    if isinstance(actual, ObjectId):
        actual = str(actual)
    if isinstance(expected, ObjectId):
        expected = str(expected)
    return actual == expected


def _condition(actual: Any, condition: Any) -> bool:
    if not isinstance(condition, dict) or not any(str(k).startswith("$") for k in condition):
        return actual is not _MISSING and _scalar_equal(actual, condition)
    for op, expected in condition.items():
        if op == "$ne":
            if actual is not _MISSING and _scalar_equal(actual, expected):
                return False
        elif op == "$eq":
            if actual is _MISSING or not _scalar_equal(actual, expected):
                return False
        elif op == "$in":
            if actual is _MISSING or not any(_scalar_equal(actual, item) for item in expected):
                return False
        elif op == "$nin":
            if actual is not _MISSING and any(_scalar_equal(actual, item) for item in expected):
                return False
        elif op == "$exists":
            if (actual is not _MISSING) != bool(expected):
                return False
        elif op in ("$gte", "$lte", "$gt", "$lt"):
            if actual is _MISSING or actual is None:
                return False
            left, right = actual, expected
            if isinstance(left, datetime) and isinstance(right, str):
                try:
                    right = datetime.fromisoformat(right)
                except ValueError:
                    pass
            try:
                if op == "$gte" and not left >= right: return False
                if op == "$lte" and not left <= right: return False
                if op == "$gt" and not left > right: return False
                if op == "$lt" and not left < right: return False
            except TypeError:
                return False
        elif op == "$regex":
            if actual is _MISSING or actual is None:
                return False
            flags = re.IGNORECASE if condition.get("$options") == "i" else 0
            if not re.search(str(expected), str(actual), flags):
                return False
        elif op == "$options":
            continue
        else:
            raise NotImplementedError(f"Unsupported PostgreSQL document query operator: {op}")
    return True


def _matches(document: dict, query: Optional[dict]) -> bool:
    for key, expected in (query or {}).items():
        if key == "$or":
            if not any(_matches(document, item) for item in expected):
                return False
        elif key == "$and":
            if not all(_matches(document, item) for item in expected):
                return False
        else:
            if not _condition(_path(document, key), expected):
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
    def __init__(self, docs: Iterable[dict]):
        self.docs = list(docs)

    def sort(self, key_or_list, direction: int = 1):
        fields = key_or_list if isinstance(key_or_list, list) else [(key_or_list, direction)]
        def sortable(value):
            if value is _MISSING:
                return (0, 0, "")
            if value is None:
                return (1, 0, "")
            if isinstance(value, datetime):
                return (1, 1, value.isoformat())
            if isinstance(value, (int, float, bool)):
                return (1, 2, float(value))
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
    def __init__(self, engine: Engine, table: Table):
        self.engine, self.table = engine, table

    def _all(self) -> list[dict]:
        with self.engine.connect() as conn:
            rows = conn.execute(select(self.table.c.document)).scalars().all()
        return [_decode(row) for row in rows]

    def find_one(self, query: Optional[dict] = None):
        for doc in self._all():
            if _matches(doc, query):
                return doc
        return None

    def find(self, query: Optional[dict] = None):
        return Cursor(doc for doc in self._all() if _matches(doc, query))

    def insert_one(self, document: dict):
        doc = copy.deepcopy(document)
        doc.setdefault("_id", ObjectId())
        doc["_id"] = str(doc["_id"])
        with self.engine.begin() as conn:
            conn.execute(insert(self.table).values(id=doc["_id"], document=_encode(doc)))
        return InsertOneResult(ObjectId(doc["_id"]))

    def update_one(self, query: dict, changes: dict):
        return self._update(query, changes, many=False)

    def update_many(self, query: dict, changes: dict):
        return self._update(query, changes, many=True)

    def _update(self, query: dict, changes: dict, many: bool):
        docs = [d for d in self._all() if _matches(d, query)]
        if not many:
            docs = docs[:1]
        modified = 0
        with self.engine.begin() as conn:
            for doc in docs:
                before = copy.deepcopy(doc)
                for key, values in changes.items():
                    if key == "$set":
                        for name, value in values.items(): _set_path(doc, name, value)
                    elif key == "$inc":
                        for name, value in values.items():
                            old = _path(doc, name)
                            _set_path(doc, name, (0 if old is _MISSING else old) + value)
                    elif key == "$unset":
                        for name in values:
                            parts = name.split(".")
                            target = doc
                            for part in parts[:-1]: target = target.get(part, {})
                            if isinstance(target, dict): target.pop(parts[-1], None)
                    else:
                        raise NotImplementedError(f"Unsupported update operator: {key}")
                if doc != before:
                    conn.execute(update(self.table).where(self.table.c.id == str(doc["_id"])).values(document=_encode(doc)))
                    modified += 1
        return UpdateResult(len(docs), modified)

    def delete_one(self, query: dict):
        return self._delete(query, many=False)

    def delete_many(self, query: dict):
        return self._delete(query, many=True)

    def _delete(self, query: dict, many: bool):
        docs = [d for d in self._all() if _matches(d, query)]
        if not many: docs = docs[:1]
        ids = [str(d["_id"]) for d in docs]
        if ids:
            with self.engine.begin() as conn:
                conn.execute(delete(self.table).where(self.table.c.id.in_(ids)))
        return DeleteResult(len(ids))

    def count_documents(self, query: Optional[dict] = None):
        return sum(1 for doc in self._all() if _matches(doc, query))

    def aggregate(self, pipeline: list[dict]):
        docs = self._all()
        for stage in pipeline:
            if "$match" in stage:
                docs = [d for d in docs if _matches(d, stage["$match"])]
            elif "$group" in stage:
                spec = stage["$group"]
                grouped: dict[Any, dict] = {}
                for doc in docs:
                    group_expr = spec.get("_id")
                    group_key = _path(doc, group_expr[1:]) if isinstance(group_expr, str) and group_expr.startswith("$") else group_expr
                    if group_key is _MISSING: group_key = None
                    row = grouped.setdefault(group_key, {"_id": group_key})
                    for name, expr in spec.items():
                        if name == "_id": continue
                        if "$sum" in expr:
                            value = expr["$sum"]
                            amount = _path(doc, value[1:]) if isinstance(value, str) and value.startswith("$") else value
                            row[name] = row.get(name, 0) + (0 if amount is _MISSING or amount is None else amount)
                docs = list(grouped.values())
            elif "$sort" in stage:
                for key, order in reversed(list(stage["$sort"].items())):
                    docs.sort(key=lambda d: d.get(key), reverse=order < 0)
            elif "$limit" in stage:
                docs = docs[:int(stage["$limit"])]
            else:
                raise NotImplementedError(f"Unsupported aggregation stage: {next(iter(stage))}")
        return Cursor(docs)


class Database:
    COLLECTIONS = ("users", "sessions", "files", "categories", "notes", "audit_logs")

    def __init__(self, engine: Engine, tables: dict[str, Table]):
        self.engine, self.tables = engine, tables
        self._collections = {name: Collection(engine, table) for name, table in tables.items()}

    def __getattr__(self, name: str):
        if name in self._collections: return self._collections[name]
        raise AttributeError(name)

    def __getitem__(self, name: str):
        return self._collections[name]

    def command(self, name: str):
        if name != "ping": raise ValueError("Only ping is supported")
        with self.engine.connect() as conn: conn.execute(select(func.now()))
        return {"ok": 1}


class DatabaseManager:
    def __init__(self):
        self.engine: Optional[Engine] = None
        self.db: Optional[Database] = None

    def connect(self) -> Database:
        if self.db is not None: return self.db
        url = os.getenv("DATABASE_URL", "").strip()
        if not url:
            raise RuntimeError("DATABASE_URL is required. Configure a PostgreSQL connection string.")
        if url.startswith("postgres://"):
            url = "postgresql+psycopg://" + url[len("postgres://"):]
        elif url.startswith("postgresql://"):
            url = "postgresql+psycopg://" + url[len("postgresql://"):]
        self.engine = create_engine(url, pool_pre_ping=True, pool_size=1, max_overflow=0)
        metadata = MetaData()
        tables = {
            name: Table(
                f"vault_{name}", metadata,
                Column("id", String(24), primary_key=True),
                Column("document", JSONB, nullable=False),
            )
            for name in Database.COLLECTIONS
        }
        metadata.create_all(self.engine)
        self.db = Database(self.engine, tables)
        return self.db

    def get_db(self) -> Database:
        return self.connect() if self.db is None else self.db

    def ping(self) -> bool:
        try:
            self.get_db().command("ping")
            return True
        except Exception:
            return False

    def close(self) -> None:
        if self.engine is not None:
            self.engine.dispose()
        self.engine = None
        self.db = None


db_manager = DatabaseManager()


def get_db() -> Database:
    return db_manager.get_db()
