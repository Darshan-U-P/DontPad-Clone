import atexit
import glob
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
from urllib.parse import urlparse

from dotenv import load_dotenv
from pymongo import MongoClient
from pymongo.errors import PyMongoError
import uvicorn

ROOT_DIR = Path(__file__).resolve().parent
load_dotenv(ROOT_DIR / ".env")

HOST = os.getenv("APP_HOST", "127.0.0.1")
PORT = int(os.getenv("APP_PORT", "8000"))
MONGODB_URI = os.getenv("MONGODB_URI", "mongodb://localhost:27017")

_mongod_proc = None


def _is_mongo_reachable(uri: str, timeout_ms: int = 1200) -> bool:
    try:
        client = MongoClient(uri, serverSelectionTimeoutMS=timeout_ms)
        client.admin.command("ping")
        client.close()
        return True
    except PyMongoError:
        return False


def _find_mongod_executable() -> str | None:
    on_path = shutil.which("mongod")
    if on_path:
        return on_path
    candidates = sorted(
        glob.glob(r"C:\Program Files\MongoDB\Server\*\bin\mongod.exe"),
        reverse=True,
    )
    return candidates[0] if candidates else None


def _cleanup_mongod() -> None:
    global _mongod_proc
    if _mongod_proc is not None and _mongod_proc.poll() is None:
        print("\n[SECRET VAULT] Stopping local MongoDB...")
        _mongod_proc.terminate()
        try:
            _mongod_proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            _mongod_proc.kill()
        _mongod_proc = None


def ensure_local_mongodb() -> None:
    global _mongod_proc
    if _is_mongo_reachable(MONGODB_URI):
        print("[SECRET VAULT] MongoDB is already running.")
        return

    parsed = urlparse(MONGODB_URI)
    host = parsed.hostname or "localhost"
    port = parsed.port or 27017
    if host not in ("localhost", "127.0.0.1"):
        print(f"[SECRET VAULT] Waiting for remote MongoDB at {MONGODB_URI}...")
        return

    mongod_bin = _find_mongod_executable()
    if not mongod_bin:
        print(
            "[SECRET VAULT] ERROR: MongoDB is not running and mongod.exe was not found.",
            file=sys.stderr,
        )
        sys.exit(1)

    mongo_data = ROOT_DIR / "mongo_data"
    mongo_data.mkdir(parents=True, exist_ok=True)
    print(f"[SECRET VAULT] Starting MongoDB on 127.0.0.1:{port}...")
    _mongod_proc = subprocess.Popen(
        [
            mongod_bin,
            "--dbpath",
            str(mongo_data),
            "--port",
            str(port),
            "--bind_ip",
            "127.0.0.1",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    atexit.register(_cleanup_mongod)

    for _ in range(25):
        if _is_mongo_reachable(MONGODB_URI, timeout_ms=500):
            print("[SECRET VAULT] MongoDB connected.")
            return
        if _mongod_proc.poll() is not None:
            break
        time.sleep(0.4)

    print("[SECRET VAULT] ERROR: Failed to start local MongoDB.", file=sys.stderr)
    _cleanup_mongod()
    sys.exit(1)


def main() -> None:
    ensure_local_mongodb()
    print(f"[SECRET VAULT] Open in browser: http://{HOST}:{PORT}")
    try:
        uvicorn.run("app.main:app", host=HOST, port=PORT, reload=False)
    finally:
        _cleanup_mongod()


if __name__ == "__main__":
    main()
