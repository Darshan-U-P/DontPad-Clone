import io
import os
from pathlib import Path
import re
import sys
import tempfile
import zipfile
import pytest
from fastapi.testclient import TestClient

TEST_TMP_DIR = Path(tempfile.mkdtemp(prefix="sv_py_test_"))
os.environ.setdefault("DATABASE_URL", "postgresql+psycopg://secret_vault:change-this-local-password@localhost:5432/secret_vault_test")
os.environ["VAULT_STORAGE_PATH"] = str(TEST_TMP_DIR / "storage")
os.environ["VAULT_SECRET_KEY"] = "pytest-pure-python-aes-gcm-master-key-2026"
os.environ["MAX_LOGIN_ATTEMPTS"] = "3"
os.environ["LOCKOUT_SECONDS"] = "60"

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.core import db_manager  # noqa: E402
from app.main import app  # noqa: E402


@pytest.fixture(scope="module")
def client():
    db = db_manager.connect()
    for col in ("users", "sessions", "files", "categories", "notes", "audit_logs"):
        db[col].delete_many({})
    with TestClient(app) as c:
        yield c
    db = db_manager.connect()
    for col in ("users", "sessions", "files", "categories", "notes", "audit_logs"):
        db[col].delete_many({})
    db_manager.close()


def test_home_gate_and_protected_routes(client: TestClient):
    home = client.get("/")
    assert home.status_code == 200
    assert "Login with Code" in home.text
    assert "Create New Account" in home.text

    # Protected dashboard redirects to home gate when unauthenticated
    dash = client.get("/dashboard", follow_redirects=False)
    assert dash.status_code == 303
    assert dash.headers["location"].startswith("/?")


def test_full_python_vault_lifecycle(client: TestClient):
    # 1. Create account #1 via home form
    setup = client.post(
        "/auth/setup",
        data={
            "username": "dhanu",
            "vault_name": "Dhanu Vault",
            "pin": "VaultPass#2026",
            "confirm_pin": "VaultPass#2026",
        },
    )
    assert setup.status_code == 200
    assert "Save this recovery key offline" in setup.text
    match = re.search(r"([23456789ABCDEFGHJKMNPQRSTUVWXYZ]{4}(?:-[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{4}){5})", setup.text)
    assert match is not None
    recovery_key = match.group(1)

    # Verify PIN is hashed with scrypt in PostgreSQL
    db = db_manager.get_db()
    user_doc = db.users.find_one({"username_lower": "dhanu"})
    assert user_doc["pin_hash"].startswith("scrypt$")
    assert "VaultPass#2026" not in user_doc["pin_hash"]

    # 2. Verify 10 default folders seeded and visible on Categories page
    cats_page = client.get("/categories")
    assert cats_page.status_code == 200
    for folder in (
        "Personal Documents",
        "Education",
        "Certificates",
        "Projects",
        "Memories",
        "Photos",
        "Videos",
        "Financial Documents",
        "Important Files",
        "Others",
    ):
        assert folder in cats_page.text

    # 3. Upload encrypted file for Dec 7, 2026
    secret_bytes = b"CONFIDENTIAL_PURE_PYTHON_VAULT_DEC_7_2026"
    edu_cat = db.categories.find_one({"user_id": user_doc["vault_id"], "slug": "education"})
    up = client.post(
        "/upload",
        files=[("files", ("College_Notes.txt", io.BytesIO(secret_bytes), "text/plain"))],
        data={
            "entry_date": "2026-12-07",
            "category_id": str(edu_cat["_id"]),
            "description": "Semester records",
            "notes": "Saved safely",
            "tags": "college, 2026",
            "is_favorite": "1",
            "is_pinned": "1",
        },
        follow_redirects=False,
    )
    assert up.status_code == 303

    file_doc = db.files.find_one({"user_id": user_doc["vault_id"]})
    file_id = str(file_doc["_id"])
    enc_path = TEST_TMP_DIR / "storage" / f"{file_doc['storage_key']}.vault"
    assert enc_path.exists()
    raw_disk = enc_path.read_bytes()
    assert raw_disk.startswith(b"SVLT1")
    assert secret_bytes not in raw_disk

    # Blocked executable rejected
    bad_up = client.post(
        "/upload",
        files=[("files", ("danger.exe", io.BytesIO(b"MZ"), "application/octet-stream"))],
        follow_redirects=False,
    )
    assert bad_up.status_code == 303
    assert "blocked" in bad_up.headers["location"].lower()

    # 4. File detail preview, download & HTTP Range streaming
    det = client.get(f"/files/{file_id}")
    assert det.status_code == 200
    assert "CONFIDENTIAL_PURE_PYTHON_VAULT_DEC_7_2026" in det.text

    dl = client.get(f"/files/{file_id}/content?download=1")
    assert dl.status_code == 200
    assert dl.content == secret_bytes

    rng = client.get(f"/files/{file_id}/content", headers={"Range": "bytes=0-11"})
    assert rng.status_code == 206
    assert rng.content == secret_bytes[:12]

    # 5. Calendar & Diary Note
    note_res = client.post(
        "/notes/create",
        data={"title": "Dec 7 Memory", "content": "All docs archived.", "entry_date": "2026-12-07"},
        follow_redirects=False,
    )
    assert note_res.status_code == 303
    cal = client.get("/calendar?year=2026&month=12&date=2026-12-07")
    assert cal.status_code == 200
    assert "College_Notes.txt" in cal.text
    assert "Dec 7 Memory" in cal.text

    # 6. Search & Dashboard
    srch = client.get("/files?q=Semester")
    assert srch.status_code == 200
    assert "College_Notes.txt" in srch.text
    assert client.get("/dashboard").status_code == 200

    # 7. Backup & Metadata Export
    meta = client.get("/vault/export-metadata")
    assert meta.status_code == 200
    assert meta.json()["app"] == "SECRET VAULT"

    backup = client.get("/vault/backup")
    assert backup.status_code == 200
    backup_bytes = backup.content
    with zipfile.ZipFile(io.BytesIO(backup_bytes), "r") as zf:
        assert "manifest.json" in zf.namelist()

    # 8. Trash -> Restore -> Permanent Delete -> Restore from Backup
    client.post(f"/files/{file_id}/trash", follow_redirects=False)
    assert "College_Notes.txt" not in client.get("/files").text
    client.post(f"/files/{file_id}/restore", follow_redirects=False)
    assert "College_Notes.txt" in client.get("/files").text
    client.post(f"/files/{file_id}/delete", follow_redirects=False)
    assert not enc_path.exists()

    restore = client.post(
        "/vault/restore",
        files={"backup_file": ("backup.zip", io.BytesIO(backup_bytes), "application/zip")},
        follow_redirects=False,
    )
    assert restore.status_code == 303
    assert "Restored+1+file" in restore.headers["location"]

    # 9. Change Password, Logout & Recovery Key Reset
    chg = client.post(
        "/change-password",
        data={"current_pin": "VaultPass#2026", "new_pin": "NewPass#99", "confirm_pin": "NewPass#99"},
        follow_redirects=False,
    )
    assert chg.status_code == 303

    client.post("/auth/logout", follow_redirects=False)
    assert client.get("/dashboard", follow_redirects=False).status_code == 303

    rec = client.post(
        "/auth/recover",
        data={
            "username": "dhanu",
            "recovery_key": recovery_key,
            "new_pin": "Recovered#77",
            "confirm_pin": "Recovered#77",
        },
    )
    assert rec.status_code == 200
    assert "Save this recovery key offline" in rec.text

    # 10. Second account isolated from first
    client.post("/auth/logout", follow_redirects=False)
    client.post(
        "/auth/setup",
        data={
            "username": "alex",
            "vault_name": "Alex Vault",
            "pin": "AlexPass#1",
            "confirm_pin": "AlexPass#1",
        },
    )
    assert "College_Notes.txt" not in client.get("/files").text
