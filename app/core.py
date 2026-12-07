from abc import ABC, abstractmethod
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import io
import json
import mimetypes
import os
from pathlib import Path
import re
import secrets
import struct
from typing import Any, BinaryIO, Dict, Iterator, List, Optional, Tuple
import zipfile
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from dotenv import load_dotenv
from fastapi import Depends, Header, HTTPException, Query, Request, status
from pydantic import BaseModel
from pymongo import ASCENDING, DESCENDING, MongoClient
from pymongo.database import Database
from pymongo.errors import PyMongoError

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")


class Settings(BaseModel):
    mongodb_uri: str = os.getenv("MONGODB_URI", "mongodb://localhost:27017")
    mongodb_db_name: str = os.getenv("MONGODB_DB_NAME", "secret_vault")
    storage_backend: str = os.getenv("STORAGE_BACKEND", "local")
    vault_storage_path: Path = Path(
        os.getenv("VAULT_STORAGE_PATH", str(BASE_DIR / "vault_storage"))
    )
    vault_secret_key: str = os.getenv(
        "VAULT_SECRET_KEY", "dev-insecure-fallback-change-in-env-immediately"
    )
    session_timeout_minutes: int = int(os.getenv("SESSION_TIMEOUT_MINUTES", "30"))
    max_file_size_mb: int = int(os.getenv("MAX_FILE_SIZE_MB", "200"))
    max_login_attempts: int = int(os.getenv("MAX_LOGIN_ATTEMPTS", "5"))
    lockout_seconds: int = int(os.getenv("LOCKOUT_SECONDS", "120"))
    cookie_secure: bool = os.getenv("COOKIE_SECURE", "false").lower() == "true"
    default_storage_quota_bytes: int = int(
        os.getenv("DEFAULT_STORAGE_QUOTA_BYTES", str(10 * 1024 * 1024 * 1024))
    )

    @property
    def max_file_size_bytes(self) -> int:
        return self.max_file_size_mb * 1024 * 1024


settings = Settings()
if not settings.vault_storage_path.is_absolute():
    settings.vault_storage_path = (BASE_DIR / settings.vault_storage_path).resolve()
settings.vault_storage_path.mkdir(parents=True, exist_ok=True)


# ---------------------------------------------------------------------------
# MongoDB Manager
# ---------------------------------------------------------------------------
class DatabaseManager:
    client: Optional[MongoClient] = None
    db: Optional[Database] = None

    def connect(self) -> Database:
        if self.client is None or self.db is None:
            self.client = MongoClient(settings.mongodb_uri, serverSelectionTimeoutMS=5000)
            self.db = self.client[settings.mongodb_db_name]
            self.ensure_indexes()
        return self.db

    def get_db(self) -> Database:
        if self.db is None:
            return self.connect()
        return self.db

    def ping(self) -> bool:
        try:
            self.get_db().command("ping")
            return True
        except PyMongoError:
            return False

    def ensure_indexes(self) -> None:
        if self.db is None:
            return
        self.db.users.create_index([("vault_id", ASCENDING)], unique=True)
        self.db.users.create_index([("username_lower", ASCENDING)], unique=True)
        self.db.sessions.create_index([("token_hash", ASCENDING)], unique=True)
        self.db.sessions.create_index([("user_id", ASCENDING)])
        self.db.sessions.create_index([("last_activity_at", DESCENDING)])
        self.db.files.create_index(
            [("user_id", ASCENDING), ("is_trashed", ASCENDING), ("entry_date", DESCENDING)]
        )
        self.db.files.create_index([("user_id", ASCENDING), ("category_id", ASCENDING)])
        self.db.files.create_index([("user_id", ASCENDING), ("upload_at", DESCENDING)])
        self.db.files.create_index([("storage_key", ASCENDING)], unique=True)
        self.db.categories.create_index(
            [("user_id", ASCENDING), ("slug", ASCENDING)], unique=True
        )
        self.db.notes.create_index([("user_id", ASCENDING), ("entry_date", DESCENDING)])
        self.db.audit_logs.create_index([("user_id", ASCENDING), ("created_at", DESCENDING)])

    def close(self) -> None:
        if self.client is not None:
            self.client.close()
            self.client = None
            self.db = None


db_manager = DatabaseManager()


def get_db() -> Database:
    return db_manager.get_db()


# ---------------------------------------------------------------------------
# Password / PIN Hashing & Session Security
# ---------------------------------------------------------------------------
SCRYPT_N = 2**14
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32
RECOVERY_ALPHABET = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"
COOKIE_NAME = "vault_session"


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def ensure_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt


def hash_secret(secret: str) -> str:
    if not secret:
        raise ValueError("Secret cannot be empty")
    salt = secrets.token_bytes(32)
    derived = hashlib.scrypt(
        secret.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=SCRYPT_DKLEN,
    )
    return (
        f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}$"
        f"{base64.b64encode(salt).decode('ascii')}$"
        f"{base64.b64encode(derived).decode('ascii')}"
    )


def verify_secret(secret: str, stored_hash: str) -> bool:
    if not secret or not stored_hash:
        return False
    try:
        parts = stored_hash.split("$")
        if len(parts) != 6 or parts[0] != "scrypt":
            return False
        salt = base64.b64decode(parts[4])
        expected = base64.b64decode(parts[5])
        derived = hashlib.scrypt(
            secret.encode("utf-8"),
            salt=salt,
            n=int(parts[1]),
            r=int(parts[2]),
            p=int(parts[3]),
            dklen=len(expected),
        )
        return hmac.compare_digest(derived, expected)
    except Exception:
        return False


def generate_recovery_key() -> str:
    raw = "".join(secrets.choice(RECOVERY_ALPHABET) for _ in range(24))
    return "-".join(raw[i : i + 4] for i in range(0, 24, 4))


def normalize_recovery_key(key: str) -> str:
    cleaned = "".join(ch for ch in key.upper() if ch.isalnum())
    return "-".join(cleaned[i : i + 4] for i in range(0, len(cleaned), 4))


def generate_session_token() -> str:
    return secrets.token_urlsafe(36)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# AES-256-GCM Chunked Private Storage
# ---------------------------------------------------------------------------
MAGIC = b"SVLT1"
CHUNK_SIZE = 1024 * 1024
GCM_TAG_SIZE = 16
HEADER_FORMAT = "<5sI12sQ"
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)


def _derive_storage_key() -> bytes:
    return hashlib.sha256(
        f"vault-file-encryption:{settings.vault_secret_key}".encode("utf-8")
    ).digest()


def _chunk_nonce(base_nonce: bytes, chunk_index: int) -> bytes:
    return bytes(a ^ b for a, b in zip(base_nonce, chunk_index.to_bytes(12, "big")))


class StorageBackend(ABC):
    @abstractmethod
    def save_stream(self, storage_key: str, stream: BinaryIO) -> Tuple[int, str]: ...

    @abstractmethod
    def save_bytes(self, storage_key: str, data: bytes) -> Tuple[int, str]: ...

    @abstractmethod
    def read_bytes(self, storage_key: str) -> bytes: ...

    @abstractmethod
    def stream_range(
        self, storage_key: str, start: int = 0, end: Optional[int] = None
    ) -> Tuple[Iterator[bytes], int]: ...

    @abstractmethod
    def get_plain_size(self, storage_key: str) -> int: ...

    @abstractmethod
    def delete(self, storage_key: str) -> None: ...

    @abstractmethod
    def exists(self, storage_key: str) -> bool: ...


class LocalEncryptedStorage(StorageBackend):
    def __init__(self, root_dir: Path) -> None:
        self.root_dir = root_dir.resolve()
        self.root_dir.mkdir(parents=True, exist_ok=True)
        self._aesgcm = AESGCM(_derive_storage_key())

    def _safe_path(self, storage_key: str) -> Path:
        clean = storage_key.replace("\\", "/").lstrip("/")
        if ".." in clean or "/" in clean or not clean:
            raise ValueError("Invalid storage key")
        target = (self.root_dir / f"{clean}.vault").resolve()
        if target.parent != self.root_dir:
            raise ValueError("Storage path traversal blocked")
        return target

    def save_stream(self, storage_key: str, stream: BinaryIO) -> Tuple[int, str]:
        target = self._safe_path(storage_key)
        tmp_target = target.with_suffix(".tmp")
        base_nonce = secrets.token_bytes(12)
        hasher = hashlib.sha256()
        total_plain = 0
        chunk_index = 0
        try:
            with open(tmp_target, "wb") as out:
                out.write(b"\x00" * HEADER_SIZE)
                while True:
                    chunk = stream.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    hasher.update(chunk)
                    total_plain += len(chunk)
                    nonce = _chunk_nonce(base_nonce, chunk_index)
                    aad = f"{storage_key}:{chunk_index}".encode("utf-8")
                    out.write(self._aesgcm.encrypt(nonce, chunk, aad))
                    chunk_index += 1
                if total_plain == 0:
                    nonce = _chunk_nonce(base_nonce, 0)
                    aad = f"{storage_key}:0".encode("utf-8")
                    out.write(self._aesgcm.encrypt(nonce, b"", aad))
                out.seek(0)
                out.write(struct.pack(HEADER_FORMAT, MAGIC, CHUNK_SIZE, base_nonce, total_plain))
            os.replace(tmp_target, target)
            return total_plain, hasher.hexdigest()
        except Exception:
            if tmp_target.exists():
                tmp_target.unlink(missing_ok=True)
            raise

    def save_bytes(self, storage_key: str, data: bytes) -> Tuple[int, str]:
        return self.save_stream(storage_key, io.BytesIO(data))

    def _read_header(self, f: BinaryIO) -> Tuple[int, bytes, int]:
        header = f.read(HEADER_SIZE)
        if len(header) != HEADER_SIZE:
            raise ValueError("Corrupted vault object header")
        magic, chunk_size, base_nonce, plain_size = struct.unpack(HEADER_FORMAT, header)
        if magic != MAGIC:
            raise ValueError("Invalid vault object format")
        return chunk_size, base_nonce, plain_size

    def get_plain_size(self, storage_key: str) -> int:
        with open(self._safe_path(storage_key), "rb") as f:
            return self._read_header(f)[2]

    def read_bytes(self, storage_key: str) -> bytes:
        it, _ = self.stream_range(storage_key, 0, None)
        return b"".join(it)

    def stream_range(
        self, storage_key: str, start: int = 0, end: Optional[int] = None
    ) -> Tuple[Iterator[bytes], int]:
        target = self._safe_path(storage_key)
        with open(target, "rb") as f:
            chunk_size, base_nonce, plain_size = self._read_header(f)
        if plain_size == 0:
            return iter([b""]), 0
        start = max(0, start)
        if end is None or end >= plain_size:
            end = plain_size - 1
        if start > end or start >= plain_size:
            return iter([]), plain_size

        def _gen() -> Iterator[bytes]:
            stride = chunk_size + GCM_TAG_SIZE
            first = start // chunk_size
            last = end // chunk_size
            with open(target, "rb") as f:
                f.seek(HEADER_SIZE + first * stride)
                for idx in range(first, last + 1):
                    rem = plain_size - idx * chunk_size
                    enc_len = min(chunk_size, rem) + GCM_TAG_SIZE
                    ct = f.read(enc_len)
                    if len(ct) != enc_len:
                        raise ValueError("Unexpected EOF while decrypting vault object")
                    pt = self._aesgcm.decrypt(
                        _chunk_nonce(base_nonce, idx), ct, f"{storage_key}:{idx}".encode("utf-8")
                    )
                    s0 = (start - idx * chunk_size) if idx == first else 0
                    s1 = (end - idx * chunk_size + 1) if idx == last else len(pt)
                    yield pt[s0:s1]

        return _gen(), plain_size

    def delete(self, storage_key: str) -> None:
        target = self._safe_path(storage_key)
        if target.exists():
            target.unlink()

    def exists(self, storage_key: str) -> bool:
        return self._safe_path(storage_key).exists()


class S3ReadyStoragePlaceholder(StorageBackend):
    """Cloud storage adapter stub ready for boto3/S3 or Cloudflare R2 integration."""

    def __init__(self) -> None:
        raise NotImplementedError("Use STORAGE_BACKEND=local or implement boto3 S3 adapter.")

    def save_stream(self, storage_key: str, stream: BinaryIO) -> Tuple[int, str]: ...
    def save_bytes(self, storage_key: str, data: bytes) -> Tuple[int, str]: ...
    def read_bytes(self, storage_key: str) -> bytes: ...
    def stream_range(self, storage_key: str, start: int = 0, end: Optional[int] = None): ...
    def get_plain_size(self, storage_key: str) -> int: ...
    def delete(self, storage_key: str) -> None: ...
    def exists(self, storage_key: str) -> bool: ...


storage_backend: StorageBackend = (
    LocalEncryptedStorage(settings.vault_storage_path)
    if settings.storage_backend == "local"
    else S3ReadyStoragePlaceholder()
)


# ---------------------------------------------------------------------------
# Categories, Audit, and Auth Context Helpers
# ---------------------------------------------------------------------------
DEFAULT_CATEGORIES = [
    {"name": "Personal Documents", "slug": "personal-documents", "color": "#6366F1", "description": "IDs, passports, personal letters & records"},
    {"name": "Education", "slug": "education", "color": "#8B5CF6", "description": "Degrees, transcripts, study notes & coursework"},
    {"name": "Certificates", "slug": "certificates", "color": "#F59E0B", "description": "Awards, licenses, certifications & achievements"},
    {"name": "Projects", "slug": "projects", "color": "#3B82F6", "description": "Work, research, code & creative projects"},
    {"name": "Memories", "slug": "memories", "color": "#EC4899", "description": "Personal milestones, keepsakes & diary entries"},
    {"name": "Photos", "slug": "photos", "color": "#06B6D4", "description": "Private photographs, scans & snapshots"},
    {"name": "Videos", "slug": "videos", "color": "#EF4444", "description": "Personal recordings, clips & video memories"},
    {"name": "Financial Documents", "slug": "financial-documents", "color": "#10B981", "description": "Statements, tax filings, receipts & contracts"},
    {"name": "Important Files", "slug": "important-files", "color": "#A855F7", "description": "Critical documents requiring priority protection"},
    {"name": "Others", "slug": "others", "color": "#64748B", "description": "Miscellaneous archives and general files"},
]


def ensure_default_categories(db: Database, user_id: str) -> None:
    now = utcnow()
    for idx, cat in enumerate(DEFAULT_CATEGORIES):
        if not db.categories.find_one({"user_id": user_id, "slug": cat["slug"]}):
            db.categories.insert_one(
                {
                    "user_id": user_id,
                    "name": cat["name"],
                    "slug": cat["slug"],
                    "color": cat["color"],
                    "description": cat["description"],
                    "is_default": True,
                    "order": idx,
                    "created_at": now,
                }
            )


def log_audit(db: Database, user_id: str, action: str, details: Optional[Dict[str, Any]] = None) -> None:
    db.audit_logs.insert_one(
        {
            "user_id": user_id,
            "action": action,
            "details": details or {},
            "created_at": utcnow(),
        }
    )


def _extract_token(request: Request, authorization: Optional[str]) -> Optional[str]:
    if authorization:
        parts = authorization.split(" ", 1)
        if len(parts) == 2 and parts[0].lower() == "bearer" and parts[1].strip():
            return parts[1].strip()
    cookie_val = request.cookies.get(COOKIE_NAME)
    return cookie_val.strip() if cookie_val else None


def resolve_auth_optional(request: Request, db: Database, authorization: Optional[str] = None) -> Optional[Dict[str, Any]]:
    token = _extract_token(request, authorization)
    if not token:
        return None
    token_hash = hash_token(token)
    session = db.sessions.find_one({"token_hash": token_hash})
    if not session or session.get("revoked"):
        return None
    user = db.users.find_one({"vault_id": session["user_id"]})
    if not user:
        return None
    timeout_minutes = int(
        user.get("settings", {}).get("session_timeout_minutes", settings.session_timeout_minutes)
    )
    now = utcnow()
    last_active = ensure_utc(session["last_activity_at"])
    elapsed = now - last_active
    if elapsed > timedelta(minutes=timeout_minutes):
        db.sessions.update_one(
            {"_id": session["_id"]},
            {"$set": {"revoked": True, "revoked_reason": "inactivity_timeout"}},
        )
        return None

    db.sessions.update_one({"_id": session["_id"]}, {"$set": {"last_activity_at": now}})
    return {
        "user": user,
        "session": session,
        "user_id": user["vault_id"],
        "token_hash": token_hash,
        "timeout_minutes": timeout_minutes,
    }


def require_auth(
    request: Request,
    authorization: Optional[str] = Header(default=None),
    db: Database = Depends(get_db),
) -> Dict[str, Any]:
    ctx = resolve_auth_optional(request, db, authorization)
    if not ctx:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required to access SECRET VAULT.",
        )
    return ctx


# ---------------------------------------------------------------------------
# File Helpers, Classification & Safe Previews
# ---------------------------------------------------------------------------
BLOCKED_EXTENSIONS = {
    ".exe", ".bat", ".cmd", ".com", ".msi", ".scr", ".pif", ".vbs", ".vbe",
    ".jse", ".wsf", ".wsh", ".ps1", ".psm1", ".dll", ".sys", ".cpl", ".hta",
}
IMAGE_EXTS = {".jpg", ".jpeg", ".png", ".webp", ".gif", ".bmp", ".svg", ".ico", ".heic", ".avif"}
VIDEO_EXTS = {".mp4", ".mov", ".webm", ".mkv", ".avi", ".m4v", ".3gp"}
AUDIO_EXTS = {".mp3", ".wav", ".ogg", ".m4a", ".flac", ".aac", ".wma"}
DOCUMENT_EXTS = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".csv", ".ppt", ".pptx",
    ".txt", ".md", ".rtf", ".odt", ".ods", ".odp", ".json", ".xml", ".yaml", ".yml", ".log",
}
ARCHIVE_EXTS = {".zip", ".rar", ".7z", ".tar", ".gz", ".bz2"}
TEXT_PREVIEW_EXTS = {
    "txt", "md", "json", "csv", "xml", "yaml", "yml", "log", "py", "html", "css", "sql", "ini", "env"
}

MIME_OVERRIDES = {
    ".md": "text/markdown",
    ".webp": "image/webp",
    ".mkv": "video/x-matroska",
    ".mov": "video/quicktime",
    ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    ".pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    ".csv": "text/csv",
    ".json": "application/json",
    ".zip": "application/zip",
}

CATEGORY_SUGGESTION_BY_GROUP = {
    "image": "photos",
    "video": "videos",
    "document": "personal-documents",
    "audio": "memories",
    "archive": "others",
    "other": "others",
}


def sanitize_filename(filename: str) -> str:
    base = Path(filename or "untitled").name
    cleaned = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", base).strip()
    return cleaned or "untitled"


def validate_upload_filename(filename: str) -> Tuple[str, str]:
    safe_name = sanitize_filename(filename)
    ext = Path(safe_name).suffix.lower()
    if ext in BLOCKED_EXTENSIONS:
        raise ValueError(f"Executable/script file type '{ext}' is blocked for vault security.")
    return safe_name, ext


def classify_file(filename: str, content_type: Optional[str] = None) -> Tuple[str, str]:
    ext = Path(filename).suffix.lower()
    guessed, _ = mimetypes.guess_type(filename)
    mime = MIME_OVERRIDES.get(ext) or content_type or guessed or "application/octet-stream"
    if mime == "application/octet-stream" and ext in MIME_OVERRIDES:
        mime = MIME_OVERRIDES[ext]

    if ext in IMAGE_EXTS or mime.startswith("image/"):
        group = "image"
    elif ext in VIDEO_EXTS or mime.startswith("video/"):
        group = "video"
    elif ext in AUDIO_EXTS or mime.startswith("audio/"):
        group = "audio"
    elif ext in DOCUMENT_EXTS or mime.startswith("text/") or mime == "application/pdf":
        group = "document"
    elif ext in ARCHIVE_EXTS:
        group = "archive"
    else:
        group = "other"
    return group, mime


def slugify(value: str) -> str:
    return re.sub(r"[^a-zA-Z0-9]+", "-", value.strip().lower()).strip("-") or "folder"


def is_valid_date_str(date_str: str) -> bool:
    try:
        datetime.strptime(date_str, "%Y-%m-%d")
        return True
    except ValueError:
        return False


def resolve_date_range(
    date_preset: Optional[str],
    date_from: Optional[str],
    date_to: Optional[str],
) -> Tuple[Optional[str], Optional[str]]:
    today = datetime.now().date()
    if date_preset == "today":
        s = today.strftime("%Y-%m-%d")
        return s, s
    if date_preset == "yesterday":
        y = (today - timedelta(days=1)).strftime("%Y-%m-%d")
        return y, y
    if date_preset == "last7":
        return (today - timedelta(days=6)).strftime("%Y-%m-%d"), today.strftime("%Y-%m-%d")
    if date_preset == "last30":
        return (today - timedelta(days=29)).strftime("%Y-%m-%d"), today.strftime("%Y-%m-%d")
    start = date_from if date_from and is_valid_date_str(date_from) else None
    end = date_to if date_to and is_valid_date_str(date_to) else None
    return start, end


def format_bytes(num: int = 0) -> str:
    if not num or num <= 0:
        return "0 B"
    units = ["B", "KB", "MB", "GB", "TB"]
    val = float(num)
    idx = 0
    while val >= 1024 and idx < len(units) - 1:
        val /= 1024
        idx += 1
    return f"{val:.0f} {units[idx]}" if (val >= 10 or idx == 0) else f"{val:.1f} {units[idx]}"


def format_display_date(date_str: str) -> str:
    try:
        dt = datetime.strptime(date_str, "%Y-%m-%d")
        return dt.strftime("%B %d, %Y").replace(" 0", " ")
    except Exception:
        return date_str or ""


def serialize_doc(doc: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if doc is None:
        return None
    out: Dict[str, Any] = {}
    for k, v in doc.items():
        if k == "_id":
            out["id"] = str(v)
        elif isinstance(v, datetime):
            out[k] = v.isoformat()
        else:
            out[k] = v
    return out


def extract_safe_inspection(data: bytes, ext: str) -> Optional[Dict[str, Any]]:
    try:
        if ext == ".zip":
            with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
                return {
                    "kind": "zip",
                    "total_entries": len(zf.infolist()),
                    "entries": [
                        {"name": i.filename, "size": format_bytes(i.file_size), "is_dir": i.is_dir()}
                        for i in zf.infolist()[:100]
                    ],
                }
        if ext == ".docx":
            from docx import Document

            doc = Document(io.BytesIO(data))
            return {
                "kind": "docx",
                "paragraphs": [p.text for p in doc.paragraphs if p.text.strip()][:80],
            }
    except Exception:
        return None
    return None
