import calendar
from contextlib import asynccontextmanager
from datetime import datetime, timedelta
import io
import json
from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Tuple
import uuid
import zipfile
from bson import ObjectId
from fastapi import (
    Depends,
    FastAPI,
    File,
    Form,
    Header,
    HTTPException,
    Query,
    Request,
    UploadFile,
    status,
)
from fastapi.responses import HTMLResponse, RedirectResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pymongo.database import Database

from .core import (
    CATEGORY_SUGGESTION_BY_GROUP,
    COOKIE_NAME,
    TEXT_PREVIEW_EXTS,
    classify_file,
    db_manager,
    ensure_default_categories,
    ensure_utc,
    extract_safe_inspection,
    format_bytes,
    format_display_date,
    generate_recovery_key,
    generate_session_token,
    get_db,
    hash_secret,
    hash_token,
    is_valid_date_str,
    log_audit,
    normalize_recovery_key,
    require_auth,
    resolve_auth_optional,
    resolve_date_range,
    sanitize_filename,
    serialize_doc,
    settings,
    slugify,
    storage_backend,
    utcnow,
    validate_upload_filename,
    verify_secret,
)

APP_DIR = Path(__file__).resolve().parent
templates = Jinja2Templates(directory=str(APP_DIR / "templates"))
templates.env.globals["format_bytes"] = format_bytes
templates.env.globals["format_display_date"] = format_display_date


@asynccontextmanager
async def lifespan(app: FastAPI):
    try:
        db_manager.connect()
    except Exception as exc:
        print(f"[SECRET VAULT] Warning: MongoDB connection deferred ({exc})")
    yield
    db_manager.close()


app = FastAPI(title="SECRET VAULT", version="2.0.0", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=str(APP_DIR / "static")), name="static")


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


# ---------------------------------------------------------------------------
# Internal Helpers
# ---------------------------------------------------------------------------
def _set_auth_cookie(response: Response, raw_token: str) -> None:
    response.set_cookie(
        key=COOKIE_NAME,
        value=raw_token,
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
        path="/",
    )


def _create_session(db: Database, user_id: str, request: Request) -> str:
    raw_token = generate_session_token()
    now = utcnow()
    db.sessions.insert_one(
        {
            "user_id": user_id,
            "token_hash": hash_token(raw_token),
            "created_at": now,
            "last_activity_at": now,
            "revoked": False,
            "user_agent": (request.headers.get("user-agent") or "")[:200],
        }
    )
    return raw_token


def _find_user_for_auth(db: Database, username: str) -> Tuple[Optional[dict], Optional[str]]:
    total = db.users.count_documents({})
    if total == 0:
        return None, "No vault account exists yet. Please create a new account first."
    cleaned = re.sub(r"\s+", " ", (username or "").strip())
    if cleaned:
        user = db.users.find_one({"username_lower": cleaned.lower()})
        if not user:
            return None, "Invalid username or secret code."
        return user, None
    if total == 1:
        return db.users.find_one({}), None
    return None, "Multiple vault accounts exist. Please enter your username."


def _base_ctx(request: Request, auth: Dict[str, Any], active_page: str, **extra) -> Dict[str, Any]:
    user = auth["user"]
    u_settings = user.get("settings", {})
    now_local = datetime.now()
    return {
        "request": request,
        "active_page": active_page,
        "user": {
            "vault_id": user["vault_id"],
            "username": user.get("username", "owner"),
            "vault_name": u_settings.get("vault_name", "SECRET VAULT"),
            "theme": u_settings.get("theme", "dark"),
            "session_timeout_minutes": u_settings.get(
                "session_timeout_minutes", settings.session_timeout_minutes
            ),
        },
        "now_date": now_local.strftime("%a, %b %d, %Y"),
        "now_time": now_local.strftime("%I:%M %p"),
        "today_str": now_local.strftime("%Y-%m-%d"),
        "msg": request.query_params.get("msg", ""),
        "err": request.query_params.get("err", ""),
        **extra,
    }


def _resolve_category(db: Database, user_id: str, category_id: Optional[str], file_group: str) -> Dict[str, str]:
    if category_id and ObjectId.is_valid(category_id):
        cat = db.categories.find_one({"_id": ObjectId(category_id), "user_id": user_id})
        if cat:
            return {"id": str(cat["_id"]), "name": cat["name"], "color": cat.get("color", "#6366F1")}
    slug = CATEGORY_SUGGESTION_BY_GROUP.get(file_group, "others")
    cat = db.categories.find_one({"user_id": user_id, "slug": slug}) or db.categories.find_one(
        {"user_id": user_id, "slug": "others"}
    )
    if cat:
        return {"id": str(cat["_id"]), "name": cat["name"], "color": cat.get("color", "#6366F1")}
    return {"id": "", "name": "Others", "color": "#64748B"}


def _get_categories_with_counts(db: Database, user_id: str) -> List[Dict[str, Any]]:
    ensure_default_categories(db, user_id)
    cats = list(
        db.categories.find({"user_id": user_id}).sort([("is_default", -1), ("order", 1), ("name", 1)])
    )
    agg = db.files.aggregate(
        [
            {"$match": {"user_id": user_id, "is_trashed": {"$ne": True}}},
            {"$group": {"_id": "$category_id", "file_count": {"$sum": 1}, "total_size": {"$sum": "$size"}}},
        ]
    )
    counts = {r["_id"]: r for r in agg}
    out = []
    for c in cats:
        item = serialize_doc(c)
        st = counts.get(item["id"], {})
        item["file_count"] = st.get("file_count", 0)
        item["total_size"] = st.get("total_size", 0)
        out.append(item)
    return out


# ---------------------------------------------------------------------------
# Health & JSON Status Endpoints
# ---------------------------------------------------------------------------
@app.get("/api/health")
def health_check():
    ok = db_manager.ping()
    return {
        "status": "ok" if ok else "degraded",
        "mongodb": "connected" if ok else "unreachable",
        "storage_backend": settings.storage_backend,
    }


@app.get("/api/auth/status")
def api_auth_status(db: Database = Depends(get_db)):
    count = db.users.count_documents({})
    return {"initialized": count > 0, "account_count": count, "vault_name": "SECRET VAULT"}


# ---------------------------------------------------------------------------
# Home Gate & Authentication (Login / Create Account / Recover)
# ---------------------------------------------------------------------------
@app.get("/", response_class=HTMLResponse)
def home_gate(
    request: Request,
    mode: str = Query(default="login"),
    db: Database = Depends(get_db),
):
    auth = resolve_auth_optional(request, db)
    if auth:
        return RedirectResponse("/dashboard", status_code=303)

    account_count = db.users.count_documents({})
    if mode not in ("login", "setup", "recover"):
        mode = "login"
    return templates.TemplateResponse(
        request,
        "login.html",
        {
            "mode": mode,
            "account_count": account_count,
            "error": request.query_params.get("err", ""),
            "msg": request.query_params.get("msg", ""),
            "username": request.query_params.get("username", ""),
            "recovery_key": "",
        },
    )


@app.post("/auth/setup", response_class=HTMLResponse)
def web_setup(
    request: Request,
    username: str = Form(...),
    vault_name: str = Form("My Secret Vault"),
    pin: str = Form(...),
    confirm_pin: str = Form(...),
    db: Database = Depends(get_db),
):
    cleaned_user = re.sub(r"\s+", " ", username.strip())
    err_msg = ""
    if len(cleaned_user) < 2:
        err_msg = "Username must be at least 2 characters."
    elif db.users.find_one({"username_lower": cleaned_user.lower()}):
        err_msg = f"Username '{cleaned_user}' already exists. Sign in with your code instead."
    elif len(pin.strip()) < 4:
        err_msg = "Secret code must be at least 4 characters."
    elif pin != confirm_pin:
        err_msg = "Secret codes do not match."

    if err_msg:
        return templates.TemplateResponse(
            request,
            "login.html",
            {
                "mode": "setup",
                "account_count": db.users.count_documents({}),
                "error": err_msg,
                "msg": "",
                "username": cleaned_user,
                "recovery_key": "",
            },
            status_code=400,
        )

    vault_id = str(uuid.uuid4())
    recovery_key = generate_recovery_key()
    now = utcnow()
    db.users.insert_one(
        {
            "vault_id": vault_id,
            "username": cleaned_user,
            "username_lower": cleaned_user.lower(),
            "pin_hash": hash_secret(pin.strip()),
            "recovery_hash": hash_secret(recovery_key),
            "failed_attempts": 0,
            "locked_until": None,
            "settings": {
                "vault_name": vault_name.strip() or f"{cleaned_user}'s Secret Vault",
                "session_timeout_minutes": settings.session_timeout_minutes,
                "theme": "dark",
            },
            "created_at": now,
            "last_login_at": now,
            "updated_at": now,
        }
    )
    ensure_default_categories(db, vault_id)
    raw_token = _create_session(db, vault_id, request)
    log_audit(db, vault_id, "account_created", {"username": cleaned_user})

    resp = templates.TemplateResponse(
        request,
        "login.html",
        {
            "mode": "recovery-saved",
            "account_count": db.users.count_documents({}),
            "error": "",
            "msg": "",
            "username": cleaned_user,
            "recovery_key": recovery_key,
        },
    )
    _set_auth_cookie(resp, raw_token)
    return resp


@app.post("/auth/login", response_class=HTMLResponse)
def web_login(
    request: Request,
    username: str = Form(""),
    pin: str = Form(...),
    db: Database = Depends(get_db),
):
    user, find_err = _find_user_for_auth(db, username)
    if find_err or not user:
        return templates.TemplateResponse(
            request,
            "login.html",
            {
                "mode": "login",
                "account_count": db.users.count_documents({}),
                "error": find_err or "Login failed.",
                "msg": "",
                "username": username,
                "recovery_key": "",
            },
            status_code=401,
        )

    now = utcnow()
    locked_until = user.get("locked_until")
    if locked_until and ensure_utc(locked_until) > now:
        remaining = int((ensure_utc(locked_until) - now).total_seconds()) + 1
        return templates.TemplateResponse(
            request,
            "login.html",
            {
                "mode": "login",
                "account_count": db.users.count_documents({}),
                "error": f"Too many incorrect attempts. Try again in {remaining}s.",
                "msg": "",
                "username": username,
                "recovery_key": "",
            },
            status_code=429,
        )

    if not verify_secret(pin.strip(), user["pin_hash"]):
        attempts = int(user.get("failed_attempts", 0)) + 1
        update: Dict[str, Any] = {"failed_attempts": attempts, "updated_at": now}
        if attempts >= settings.max_login_attempts:
            update["locked_until"] = now + timedelta(seconds=settings.lockout_seconds)
            update["failed_attempts"] = 0
            err_msg = f"Too many failed attempts. Account locked for {settings.lockout_seconds}s."
        else:
            left = settings.max_login_attempts - attempts
            err_msg = f"Incorrect secret code. {left} attempt(s) remaining before temporary lock."
        db.users.update_one({"_id": user["_id"]}, {"$set": update})
        log_audit(db, user["vault_id"], "login_failed", {"attempts": attempts})
        return templates.TemplateResponse(
            request,
            "login.html",
            {
                "mode": "login",
                "account_count": db.users.count_documents({}),
                "error": err_msg,
                "msg": "",
                "username": username,
                "recovery_key": "",
            },
            status_code=401,
        )

    db.users.update_one(
        {"_id": user["_id"]},
        {"$set": {"failed_attempts": 0, "locked_until": None, "last_login_at": now}},
    )
    ensure_default_categories(db, user["vault_id"])
    raw_token = _create_session(db, user["vault_id"], request)
    log_audit(db, user["vault_id"], "login_success")

    resp = RedirectResponse("/dashboard", status_code=303)
    _set_auth_cookie(resp, raw_token)
    return resp


@app.post("/auth/recover", response_class=HTMLResponse)
def web_recover(
    request: Request,
    username: str = Form(""),
    recovery_key: str = Form(...),
    new_pin: str = Form(...),
    confirm_pin: str = Form(...),
    db: Database = Depends(get_db),
):
    user, find_err = _find_user_for_auth(db, username)
    err_msg = find_err or ""
    if not err_msg:
        if len(new_pin.strip()) < 4:
            err_msg = "New secret code must be at least 4 characters."
        elif new_pin != confirm_pin:
            err_msg = "New secret codes do not match."
        elif not verify_secret(normalize_recovery_key(recovery_key), user["recovery_hash"]):
            err_msg = "Invalid recovery key."

    if err_msg:
        return templates.TemplateResponse(
            request,
            "login.html",
            {
                "mode": "recover",
                "account_count": db.users.count_documents({}),
                "error": err_msg,
                "msg": "",
                "username": username,
                "recovery_key": "",
            },
            status_code=401,
        )

    now = utcnow()
    new_key = generate_recovery_key()
    db.users.update_one(
        {"_id": user["_id"]},
        {
            "$set": {
                "pin_hash": hash_secret(new_pin.strip()),
                "recovery_hash": hash_secret(new_key),
                "failed_attempts": 0,
                "locked_until": None,
                "last_login_at": now,
                "updated_at": now,
            }
        },
    )
    db.sessions.update_many(
        {"user_id": user["vault_id"]},
        {"$set": {"revoked": True, "revoked_reason": "vault_recovered"}},
    )
    raw_token = _create_session(db, user["vault_id"], request)
    log_audit(db, user["vault_id"], "vault_recovered")

    resp = templates.TemplateResponse(
        request,
        "login.html",
        {
            "mode": "recovery-saved",
            "account_count": db.users.count_documents({}),
            "error": "",
            "msg": "",
            "username": user.get("username", ""),
            "recovery_key": new_key,
        },
    )
    _set_auth_cookie(resp, raw_token)
    return resp


@app.post("/auth/logout")
def web_logout(request: Request, db: Database = Depends(get_db)):
    auth = resolve_auth_optional(request, db)
    if auth:
        db.sessions.update_one(
            {"_id": auth["session"]["_id"]},
            {"$set": {"revoked": True, "revoked_reason": "user_logout"}},
        )
        log_audit(db, auth["user_id"], "logout")
    resp = RedirectResponse("/?msg=Vault+locked+securely", status_code=303)
    resp.delete_cookie(COOKIE_NAME, path="/")
    return resp


# ---------------------------------------------------------------------------
# Dashboard
# ---------------------------------------------------------------------------
@app.get("/dashboard", response_class=HTMLResponse)
def dashboard_page(request: Request, db: Database = Depends(get_db)):
    auth = resolve_auth_optional(request, db)
    if not auth:
        return RedirectResponse("/?err=Please+unlock+your+vault+first", status_code=303)

    user_id = auth["user_id"]
    today_str = datetime.now().strftime("%Y-%m-%d")
    active = {"user_id": user_id, "is_trashed": {"$ne": True}}

    group_stats = {
        r["_id"]: r
        for r in db.files.aggregate(
            [{"$match": active}, {"$group": {"_id": "$file_group", "count": {"$sum": 1}, "size": {"$sum": "$size"}}}]
        )
    }
    total_docs = group_stats.get("document", {}).get("count", 0)
    total_images = group_stats.get("image", {}).get("count", 0)
    total_videos = group_stats.get("video", {}).get("count", 0)
    total_audio = group_stats.get("audio", {}).get("count", 0)
    total_others = group_stats.get("archive", {}).get("count", 0) + group_stats.get("other", {}).get("count", 0)
    total_files = sum(r.get("count", 0) for r in group_stats.values())
    active_bytes = sum(r.get("size", 0) for r in group_stats.values())

    trashed_agg = list(
        db.files.aggregate(
            [{"$match": {"user_id": user_id, "is_trashed": True}}, {"$group": {"_id": None, "size": {"$sum": "$size"}}}]
        )
    )
    storage_used = active_bytes + (trashed_agg[0]["size"] if trashed_agg else 0)
    quota = settings.default_storage_quota_bytes
    storage_pct = min(100, round((storage_used / max(1, quota)) * 100))

    recent_files = [serialize_doc(d) for d in db.files.find(active).sort("upload_at", -1).limit(8)]
    pinned_files = [
        serialize_doc(d)
        for d in db.files.find({**active, "$or": [{"is_pinned": True}, {"is_favorite": True}]})
        .sort("upload_at", -1)
        .limit(4)
    ]
    recently_opened = [
        serialize_doc(d)
        for d in db.files.find({**active, "last_opened_at": {"$ne": None}})
        .sort("last_opened_at", -1)
        .limit(6)
    ]
    today_files = [
        serialize_doc(d) for d in db.files.find({**active, "entry_date": today_str}).sort("upload_at", -1)
    ]
    notes_count = db.notes.count_documents({"user_id": user_id})

    ctx = _base_ctx(
        request,
        auth,
        "dashboard",
        stats={
            "total_documents": total_docs,
            "total_images": total_images,
            "total_videos": total_videos,
            "total_audio": total_audio,
            "total_others": total_others,
            "total_files": total_files,
            "total_notes": notes_count,
            "storage_used": storage_used,
            "storage_quota": quota,
            "storage_pct": storage_pct if storage_used == 0 else max(2, storage_pct),
        },
        recent_files=recent_files,
        pinned_files=pinned_files,
        recently_opened=recently_opened,
        today_files=today_files,
    )
    return templates.TemplateResponse(request, "dashboard.html", ctx)


# ---------------------------------------------------------------------------
# All Files (Search & Filters)
# ---------------------------------------------------------------------------
@app.get("/files", response_class=HTMLResponse)
def files_page(
    request: Request,
    q: str = Query(default=""),
    category_id: str = Query(default=""),
    file_group: str = Query(default=""),
    extension: str = Query(default=""),
    date_preset: str = Query(default=""),
    date_from: str = Query(default=""),
    date_to: str = Query(default=""),
    favorites: str = Query(default=""),
    sort_by: str = Query(default="entry_date"),
    sort_dir: str = Query(default="desc"),
    view: str = Query(default="grid"),
    db: Database = Depends(get_db),
):
    auth = resolve_auth_optional(request, db)
    if not auth:
        return RedirectResponse("/?err=Please+unlock+your+vault+first", status_code=303)

    user_id = auth["user_id"]
    query: Dict[str, Any] = {"user_id": user_id, "is_trashed": {"$ne": True}}
    if category_id:
        query["category_id"] = category_id
    if file_group:
        query["file_group"] = file_group
    if extension.strip():
        query["extension"] = extension.strip().lstrip(".").lower()
    if favorites == "1":
        query["is_favorite"] = True

    start_d, end_d = resolve_date_range(date_preset or None, date_from or None, date_to or None)
    if start_d or end_d:
        cond: Dict[str, str] = {}
        if start_d:
            cond["$gte"] = start_d
        if end_d:
            cond["$lte"] = end_d
        query["entry_date"] = cond

    if q.strip():
        regex = {"$regex": re.escape(q.strip()), "$options": "i"}
        query["$or"] = [
            {"name": regex},
            {"description": regex},
            {"notes": regex},
            {"category_name": regex},
            {"extension": regex},
            {"entry_date": regex},
            {"tags": regex},
        ]

    sort_map = {
        "entry_date": "entry_date",
        "upload_date": "upload_at",
        "name": "name",
        "size": "size",
        "type": "extension",
    }
    sort_field = sort_map.get(sort_by, "entry_date")
    direction = 1 if sort_dir.lower() == "asc" else -1

    files = [
        serialize_doc(d)
        for d in db.files.find(query).sort([(sort_field, direction), ("upload_at", -1)]).limit(250)
    ]
    categories = _get_categories_with_counts(db, user_id)

    ctx = _base_ctx(
        request,
        auth,
        "files",
        files=files,
        categories=categories,
        filters={
            "q": q,
            "category_id": category_id,
            "file_group": file_group,
            "extension": extension,
            "date_preset": date_preset,
            "date_from": date_from,
            "date_to": date_to,
            "favorites": favorites,
            "sort_by": sort_by,
            "sort_dir": sort_dir,
            "view": view,
        },
    )
    return templates.TemplateResponse(request, "files.html", ctx)


# ---------------------------------------------------------------------------
# Upload Files
# ---------------------------------------------------------------------------
@app.get("/upload", response_class=HTMLResponse)
def upload_page(
    request: Request,
    date: str = Query(default=""),
    category_id: str = Query(default=""),
    db: Database = Depends(get_db),
):
    auth = resolve_auth_optional(request, db)
    if not auth:
        return RedirectResponse("/?err=Please+unlock+your+vault+first", status_code=303)

    categories = _get_categories_with_counts(db, auth["user_id"])
    default_date = date if is_valid_date_str(date) else datetime.now().strftime("%Y-%m-%d")
    ctx = _base_ctx(
        request,
        auth,
        "upload",
        categories=categories,
        default_date=default_date,
        selected_cat_id=category_id,
        max_mb=settings.max_file_size_mb,
    )
    return templates.TemplateResponse(request, "upload.html", ctx)


@app.post("/upload")
async def web_upload_files(
    request: Request,
    files: List[UploadFile] = File(...),
    entry_date: str = Form(""),
    category_id: str = Form(""),
    description: str = Form(""),
    notes: str = Form(""),
    tags: str = Form(""),
    is_favorite: Optional[str] = Form(default=None),
    is_pinned: Optional[str] = Form(default=None),
    db: Database = Depends(get_db),
):
    auth = resolve_auth_optional(request, db)
    if not auth:
        return RedirectResponse("/?err=Session+expired", status_code=303)

    user_id = auth["user_id"]
    now_local = datetime.now()
    now_utc = utcnow()
    upload_date_str = now_local.strftime("%Y-%m-%d")
    upload_time_str = now_local.strftime("%H:%M:%S")
    selected_date = (
        entry_date.strip() if entry_date and is_valid_date_str(entry_date.strip()) else upload_date_str
    )
    parsed_tags = [t.strip() for t in tags.split(",") if t.strip()][:20]
    fav = bool(is_favorite)
    pin = bool(is_pinned)

    saved_count = 0
    for upload in files:
        if not upload.filename:
            continue
        try:
            safe_name, ext = validate_upload_filename(upload.filename)
        except ValueError as exc:
            return RedirectResponse(f"/upload?err={str(exc).replace(' ', '+')}", status_code=303)

        buf = io.BytesIO()
        total_read = 0
        while True:
            chunk = await upload.read(1024 * 1024)
            if not chunk:
                break
            total_read += len(chunk)
            if total_read > settings.max_file_size_bytes:
                return RedirectResponse(
                    f"/upload?err=File+exceeds+maximum+limit+of+{settings.max_file_size_mb}MB",
                    status_code=303,
                )
            buf.write(chunk)

        buf.seek(0)
        file_group, mime_type = classify_file(safe_name, upload.content_type)
        cat_info = _resolve_category(db, user_id, category_id, file_group)
        storage_key = str(uuid.uuid4())
        plain_size, sha256_hex = storage_backend.save_stream(storage_key, buf)

        res = db.files.insert_one(
            {
                "user_id": user_id,
                "name": safe_name,
                "original_name": safe_name,
                "extension": ext.lstrip(".").lower() or "bin",
                "mime_type": mime_type,
                "file_group": file_group,
                "size": plain_size,
                "sha256": sha256_hex,
                "storage_key": storage_key,
                "category_id": cat_info["id"],
                "category_name": cat_info["name"],
                "category_color": cat_info["color"],
                "upload_date": upload_date_str,
                "upload_time": upload_time_str,
                "upload_at": now_utc,
                "entry_date": selected_date,
                "description": description.strip(),
                "notes": notes.strip(),
                "tags": parsed_tags,
                "is_favorite": fav,
                "is_pinned": pin,
                "is_trashed": False,
                "trashed_at": None,
                "last_opened_at": None,
                "updated_at": now_utc,
            }
        )
        saved_count += 1
        log_audit(db, user_id, "file_uploaded", {"file_id": str(res.inserted_id), "name": safe_name})

    return RedirectResponse(
        f"/calendar?date={selected_date}&msg=Encrypted+and+saved+{saved_count}+file(s)",
        status_code=303,
    )


# ---------------------------------------------------------------------------
# Calendar / Timeline (Date-Based Digital Diary)
# ---------------------------------------------------------------------------
@app.get("/calendar", response_class=HTMLResponse)
def calendar_page(
    request: Request,
    year: Optional[int] = Query(default=None),
    month: Optional[int] = Query(default=None),
    date: str = Query(default=""),
    view: str = Query(default="calendar"),
    db: Database = Depends(get_db),
):
    auth = resolve_auth_optional(request, db)
    if not auth:
        return RedirectResponse("/?err=Please+unlock+your+vault+first", status_code=303)

    user_id = auth["user_id"]
    now_local = datetime.now()
    today_str = now_local.strftime("%Y-%m-%d")

    selected_date = date if is_valid_date_str(date) else today_str
    if year is None or month is None:
        sel_dt = datetime.strptime(selected_date, "%Y-%m-%d")
        year = year or sel_dt.year
        month = month or sel_dt.month
    if month < 1:
        month, year = 12, year - 1
    elif month > 12:
        month, year = 1, year + 1

    prefix = f"{year:04d}-{month:02d}-"
    month_files = list(
        db.files.find(
            {"user_id": user_id, "is_trashed": {"$ne": True}, "entry_date": {"$regex": f"^{re.escape(prefix)}"}}
        ).sort("upload_at", -1)
    )
    month_notes = list(
        db.notes.find({"user_id": user_id, "entry_date": {"$regex": f"^{re.escape(prefix)}"}}).sort(
            "created_at", -1
        )
    )

    days_map: Dict[str, Dict[str, List[Dict[str, Any]]]] = {}
    for f in month_files:
        d = f["entry_date"]
        days_map.setdefault(d, {"files": [], "notes": []})["files"].append(serialize_doc(f))
    for n in month_notes:
        d = n["entry_date"]
        days_map.setdefault(d, {"files": [], "notes": []})["notes"].append(serialize_doc(n))

    cal_weeks = calendar.Calendar(firstweekday=6).monthdayscalendar(year, month)
    prev_y, prev_m = (year - 1, 12) if month == 1 else (year, month - 1)
    next_y, next_m = (year + 1, 1) if month == 12 else (year, month + 1)
    month_title = datetime(year, month, 1).strftime("%B %Y")
    selected_entry = days_map.get(selected_date, {"files": [], "notes": []})
    timeline_dates = sorted(days_map.keys(), reverse=True)

    ctx = _base_ctx(
        request,
        auth,
        "calendar",
        year=year,
        month=month,
        month_title=month_title,
        prev_y=prev_y,
        prev_m=prev_m,
        next_y=next_y,
        next_m=next_m,
        cal_weeks=cal_weeks,
        days_map=days_map,
        selected_date=selected_date,
        selected_entry=selected_entry,
        timeline_dates=timeline_dates,
        view_type=view,
    )
    return templates.TemplateResponse(request, "calendar.html", ctx)


# ---------------------------------------------------------------------------
# Categories, Private Notes & Trash
# ---------------------------------------------------------------------------
@app.get("/categories", response_class=HTMLResponse)
def categories_page(
    request: Request,
    tab: str = Query(default="folders"),
    cat_id: str = Query(default=""),
    db: Database = Depends(get_db),
):
    auth = resolve_auth_optional(request, db)
    if not auth:
        return RedirectResponse("/?err=Please+unlock+your+vault+first", status_code=303)

    user_id = auth["user_id"]
    categories = _get_categories_with_counts(db, user_id)
    selected_cat = next((c for c in categories if c["id"] == cat_id), None)
    cat_files = []
    if selected_cat:
        cat_files = [
            serialize_doc(f)
            for f in db.files.find(
                {"user_id": user_id, "category_id": selected_cat["id"], "is_trashed": {"$ne": True}}
            ).sort("upload_at", -1)
        ]

    notes = [
        serialize_doc(n)
        for n in db.notes.find({"user_id": user_id}).sort([("is_pinned", -1), ("entry_date", -1)])
    ]
    trashed_files = [
        serialize_doc(f)
        for f in db.files.find({"user_id": user_id, "is_trashed": True}).sort("trashed_at", -1)
    ]

    ctx = _base_ctx(
        request,
        auth,
        "categories",
        tab=tab,
        categories=categories,
        selected_cat=selected_cat,
        cat_files=cat_files,
        notes=notes,
        trashed_files=trashed_files,
    )
    return templates.TemplateResponse(request, "categories.html", ctx)


@app.post("/categories/create")
def web_create_category(
    request: Request,
    name: str = Form(...),
    description: str = Form(""),
    color: str = Form("#6366F1"),
    db: Database = Depends(get_db),
):
    auth = resolve_auth_optional(request, db)
    if not auth:
        return RedirectResponse("/?err=Session+expired", status_code=303)

    user_id = auth["user_id"]
    clean_name = name.strip()
    if not clean_name:
        return RedirectResponse("/categories?err=Folder+name+cannot+be+empty", status_code=303)

    base_slug = slugify(clean_name)
    slug = base_slug
    counter = 1
    while db.categories.find_one({"user_id": user_id, "slug": slug}):
        counter += 1
        slug = f"{base_slug}-{counter}"

    res = db.categories.insert_one(
        {
            "user_id": user_id,
            "name": clean_name,
            "slug": slug,
            "color": color,
            "description": description.strip(),
            "is_default": False,
            "order": 100,
            "created_at": utcnow(),
        }
    )
    log_audit(db, user_id, "category_created", {"name": clean_name})
    return RedirectResponse(f"/categories?cat_id={res.inserted_id}&msg=Folder+created", status_code=303)


@app.post("/categories/{cat_id}/delete")
def web_delete_category(request: Request, cat_id: str, db: Database = Depends(get_db)):
    auth = resolve_auth_optional(request, db)
    if not auth:
        return RedirectResponse("/?err=Session+expired", status_code=303)
    user_id = auth["user_id"]
    if not ObjectId.is_valid(cat_id):
        return RedirectResponse("/categories?err=Invalid+folder", status_code=303)

    cat = db.categories.find_one({"_id": ObjectId(cat_id), "user_id": user_id})
    if not cat or cat.get("is_default"):
        return RedirectResponse("/categories?err=Default+folders+cannot+be+deleted", status_code=303)

    others = db.categories.find_one({"user_id": user_id, "slug": "others"})
    if others:
        db.files.update_many(
            {"user_id": user_id, "category_id": cat_id},
            {"$set": {"category_id": str(others["_id"]), "category_name": others["name"]}},
        )
    db.categories.delete_one({"_id": cat["_id"]})
    log_audit(db, user_id, "category_deleted", {"name": cat["name"]})
    return RedirectResponse("/categories?msg=Custom+folder+deleted.+Files+moved+to+Others", status_code=303)


@app.post("/notes/create")
def web_create_note(
    request: Request,
    title: str = Form(...),
    content: str = Form(""),
    entry_date: str = Form(""),
    next_url: str = Form("/categories?tab=notes"),
    db: Database = Depends(get_db),
):
    auth = resolve_auth_optional(request, db)
    if not auth:
        return RedirectResponse("/?err=Session+expired", status_code=303)

    clean_date = entry_date if is_valid_date_str(entry_date) else datetime.now().strftime("%Y-%m-%d")
    now = utcnow()
    db.notes.insert_one(
        {
            "user_id": auth["user_id"],
            "title": title.strip() or "Untitled Note",
            "content": content,
            "entry_date": clean_date,
            "is_pinned": False,
            "created_at": now,
            "updated_at": now,
        }
    )
    log_audit(db, auth["user_id"], "note_created", {"title": title.strip()})
    sep = "&" if "?" in next_url else "?"
    return RedirectResponse(f"{next_url}{sep}msg=Note+saved", status_code=303)


@app.post("/notes/{note_id}/toggle")
def web_toggle_note(request: Request, note_id: str, db: Database = Depends(get_db)):
    auth = resolve_auth_optional(request, db)
    if not auth:
        return RedirectResponse("/?err=Session+expired", status_code=303)
    if ObjectId.is_valid(note_id):
        n = db.notes.find_one({"_id": ObjectId(note_id), "user_id": auth["user_id"]})
        if n:
            db.notes.update_one({"_id": n["_id"]}, {"$set": {"is_pinned": not n.get("is_pinned", False)}})
    return RedirectResponse("/categories?tab=notes", status_code=303)


@app.post("/notes/{note_id}/delete")
def web_delete_note(
    request: Request,
    note_id: str,
    next_url: str = Form("/categories?tab=notes"),
    db: Database = Depends(get_db),
):
    auth = resolve_auth_optional(request, db)
    if not auth:
        return RedirectResponse("/?err=Session+expired", status_code=303)
    if ObjectId.is_valid(note_id):
        db.notes.delete_one({"_id": ObjectId(note_id), "user_id": auth["user_id"]})
    sep = "&" if "?" in next_url else "?"
    return RedirectResponse(f"{next_url}{sep}msg=Note+deleted", status_code=303)


# ---------------------------------------------------------------------------
# File Details, Preview, Stream, Edit, Trash & Delete
# ---------------------------------------------------------------------------
@app.get("/files/{file_id}", response_class=HTMLResponse)
def file_details_page(
    request: Request,
    file_id: str,
    edit: str = Query(default=""),
    db: Database = Depends(get_db),
):
    auth = resolve_auth_optional(request, db)
    if not auth:
        return RedirectResponse("/?err=Please+unlock+your+vault+first", status_code=303)
    if not ObjectId.is_valid(file_id):
        return RedirectResponse("/files?err=Invalid+file+ID", status_code=303)

    user_id = auth["user_id"]
    doc = db.files.find_one({"_id": ObjectId(file_id), "user_id": user_id})
    if not doc:
        return RedirectResponse("/files?err=File+not+found", status_code=303)

    now = utcnow()
    db.files.update_one({"_id": doc["_id"]}, {"$set": {"last_opened_at": now}})
    file_obj = serialize_doc(doc)

    ext = (file_obj.get("extension") or "").lower()
    text_preview = None
    inspection = None
    if ext in TEXT_PREVIEW_EXTS and file_obj.get("size", 0) <= 2 * 1024 * 1024:
        try:
            text_preview = storage_backend.read_bytes(doc["storage_key"]).decode("utf-8", errors="replace")[:100000]
        except Exception:
            pass
    elif ext in ("docx", "zip") and file_obj.get("size", 0) <= 20 * 1024 * 1024:
        try:
            inspection = extract_safe_inspection(storage_backend.read_bytes(doc["storage_key"]), f".{ext}")
        except Exception:
            pass

    categories = _get_categories_with_counts(db, user_id)
    ctx = _base_ctx(
        request,
        auth,
        "files",
        file=file_obj,
        categories=categories,
        editing=(edit == "1"),
        text_preview=text_preview,
        inspection=inspection,
    )
    return templates.TemplateResponse(request, "file_detail.html", ctx)


@app.get("/files/{file_id}/content")
def stream_file_content(
    file_id: str,
    download: int = Query(default=0),
    range_header: Optional[str] = Header(default=None, alias="Range"),
    auth=Depends(require_auth),
    db: Database = Depends(get_db),
):
    user_id = auth["user_id"]
    if not ObjectId.is_valid(file_id):
        raise HTTPException(status_code=400, detail="Invalid file ID")
    doc = db.files.find_one({"_id": ObjectId(file_id), "user_id": user_id})
    if not doc:
        raise HTTPException(status_code=404, detail="File not found")

    key = doc["storage_key"]
    if not storage_backend.exists(key):
        raise HTTPException(status_code=404, detail="Stored encrypted file missing")

    total_size = storage_backend.get_plain_size(key)
    mime_type = doc.get("mime_type") or "application/octet-stream"
    safe_name = sanitize_filename(doc["name"])
    disposition = "attachment" if download else "inline"

    headers_base = {
        "Content-Disposition": f'{disposition}; filename="{safe_name}"',
        "Accept-Ranges": "bytes",
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store, private",
    }
    if download:
        log_audit(db, user_id, "file_downloaded", {"file_id": file_id, "name": safe_name})

    if range_header and total_size > 0:
        m = re.match(r"bytes=(\d+)-(\d*)", range_header.strip())
        if not m:
            raise HTTPException(status_code=416, detail="Invalid Range header")
        start = int(m.group(1))
        end = int(m.group(2)) if m.group(2) else total_size - 1
        if start >= total_size or end < start:
            raise HTTPException(status_code=416, detail="Range not satisfiable")
        end = min(end, total_size - 1)
        stream_it, _ = storage_backend.stream_range(key, start, end)
        return StreamingResponse(
            stream_it,
            status_code=206,
            media_type=mime_type,
            headers={
                **headers_base,
                "Content-Range": f"bytes {start}-{end}/{total_size}",
                "Content-Length": str(end - start + 1),
            },
        )

    stream_it, _ = storage_backend.stream_range(key, 0, None)
    return StreamingResponse(
        stream_it,
        media_type=mime_type,
        headers={**headers_base, "Content-Length": str(total_size)},
    )


@app.post("/files/{file_id}/edit")
def web_edit_file(
    request: Request,
    file_id: str,
    name: str = Form(...),
    entry_date: str = Form(...),
    category_id: str = Form(...),
    description: str = Form(""),
    notes: str = Form(""),
    tags: str = Form(""),
    next_url: str = Form(""),
    db: Database = Depends(get_db),
):
    auth = resolve_auth_optional(request, db)
    if not auth:
        return RedirectResponse("/?err=Session+expired", status_code=303)
    user_id = auth["user_id"]
    if not ObjectId.is_valid(file_id):
        return RedirectResponse("/files", status_code=303)
    doc = db.files.find_one({"_id": ObjectId(file_id), "user_id": user_id})
    if not doc:
        return RedirectResponse("/files", status_code=303)

    updates: Dict[str, Any] = {
        "name": sanitize_filename(name),
        "description": description.strip(),
        "notes": notes.strip(),
        "tags": [t.strip() for t in tags.split(",") if t.strip()][:20],
        "updated_at": utcnow(),
    }
    if is_valid_date_str(entry_date):
        updates["entry_date"] = entry_date
    if ObjectId.is_valid(category_id):
        cat = db.categories.find_one({"_id": ObjectId(category_id), "user_id": user_id})
        if cat:
            updates["category_id"] = str(cat["_id"])
            updates["category_name"] = cat["name"]
            updates["category_color"] = cat.get("color", "#6366F1")

    db.files.update_one({"_id": doc["_id"]}, {"$set": updates})
    log_audit(db, user_id, "file_updated", {"file_id": file_id})
    dest = next_url or f"/files/{file_id}"
    sep = "&" if "?" in dest else "?"
    return RedirectResponse(f"{dest}{sep}msg=File+updated", status_code=303)


@app.post("/files/{file_id}/move")
def web_move_file_category(
    request: Request,
    file_id: str,
    category_id: str = Form(...),
    next_url: str = Form("/categories"),
    db: Database = Depends(get_db),
):
    auth = resolve_auth_optional(request, db)
    if not auth:
        return RedirectResponse("/?err=Session+expired", status_code=303)
    user_id = auth["user_id"]
    if ObjectId.is_valid(file_id) and ObjectId.is_valid(category_id):
        cat = db.categories.find_one({"_id": ObjectId(category_id), "user_id": user_id})
        if cat:
            db.files.update_one(
                {"_id": ObjectId(file_id), "user_id": user_id},
                {
                    "$set": {
                        "category_id": str(cat["_id"]),
                        "category_name": cat["name"],
                        "category_color": cat.get("color", "#6366F1"),
                        "updated_at": utcnow(),
                    }
                },
            )
    sep = "&" if "?" in next_url else "?"
    return RedirectResponse(f"{next_url}{sep}msg=File+moved", status_code=303)


@app.post("/files/{file_id}/toggle")
def web_toggle_file_flag(
    request: Request,
    file_id: str,
    field: str = Form(...),
    next_url: str = Form(""),
    db: Database = Depends(get_db),
):
    auth = resolve_auth_optional(request, db)
    if not auth:
        return RedirectResponse("/?err=Session+expired", status_code=303)
    if ObjectId.is_valid(file_id) and field in ("is_favorite", "is_pinned"):
        doc = db.files.find_one({"_id": ObjectId(file_id), "user_id": auth["user_id"]})
        if doc:
            db.files.update_one({"_id": doc["_id"]}, {"$set": {field: not bool(doc.get(field))}})
    return RedirectResponse(next_url or f"/files/{file_id}", status_code=303)


@app.post("/files/{file_id}/trash")
def web_trash_file(request: Request, file_id: str, db: Database = Depends(get_db)):
    auth = resolve_auth_optional(request, db)
    if not auth:
        return RedirectResponse("/?err=Session+expired", status_code=303)
    if ObjectId.is_valid(file_id):
        now = utcnow()
        db.files.update_one(
            {"_id": ObjectId(file_id), "user_id": auth["user_id"]},
            {"$set": {"is_trashed": True, "trashed_at": now, "updated_at": now}},
        )
        log_audit(db, auth["user_id"], "file_trashed", {"file_id": file_id})
    return RedirectResponse("/files?msg=Moved+to+Trash", status_code=303)


@app.post("/files/{file_id}/restore")
def web_restore_file(request: Request, file_id: str, db: Database = Depends(get_db)):
    auth = resolve_auth_optional(request, db)
    if not auth:
        return RedirectResponse("/?err=Session+expired", status_code=303)
    if ObjectId.is_valid(file_id):
        db.files.update_one(
            {"_id": ObjectId(file_id), "user_id": auth["user_id"]},
            {"$set": {"is_trashed": False, "trashed_at": None, "updated_at": utcnow()}},
        )
        log_audit(db, auth["user_id"], "file_restored", {"file_id": file_id})
    return RedirectResponse("/categories?tab=trash&msg=File+restored+to+vault", status_code=303)


@app.post("/files/{file_id}/delete")
def web_delete_file_forever(request: Request, file_id: str, db: Database = Depends(get_db)):
    auth = resolve_auth_optional(request, db)
    if not auth:
        return RedirectResponse("/?err=Session+expired", status_code=303)
    if ObjectId.is_valid(file_id):
        doc = db.files.find_one({"_id": ObjectId(file_id), "user_id": auth["user_id"]})
        if doc:
            storage_backend.delete(doc["storage_key"])
            db.files.delete_one({"_id": doc["_id"]})
            log_audit(db, auth["user_id"], "file_deleted_permanently", {"file_id": file_id})
    return RedirectResponse("/categories?tab=trash&msg=File+permanently+deleted", status_code=303)


@app.post("/trash/empty")
def web_empty_trash(request: Request, db: Database = Depends(get_db)):
    auth = resolve_auth_optional(request, db)
    if not auth:
        return RedirectResponse("/?err=Session+expired", status_code=303)
    trashed = list(db.files.find({"user_id": auth["user_id"], "is_trashed": True}))
    for doc in trashed:
        storage_backend.delete(doc["storage_key"])
    res = db.files.delete_many({"user_id": auth["user_id"], "is_trashed": True})
    log_audit(db, auth["user_id"], "trash_emptied", {"deleted_count": res.deleted_count})
    return RedirectResponse(
        f"/categories?tab=trash&msg=Emptied+Trash+({res.deleted_count}+deleted)", status_code=303
    )


# ---------------------------------------------------------------------------
# Settings, Change Password, Export, Backup & Restore
# ---------------------------------------------------------------------------
@app.get("/settings", response_class=HTMLResponse)
def settings_page(
    request: Request,
    new_key: str = Query(default=""),
    db: Database = Depends(get_db),
):
    auth = resolve_auth_optional(request, db)
    if not auth:
        return RedirectResponse("/?err=Please+unlock+your+vault+first", status_code=303)
    logs = [
        serialize_doc(l)
        for l in db.audit_logs.find({"user_id": auth["user_id"]}).sort("created_at", -1).limit(15)
    ]
    ctx = _base_ctx(
        request,
        auth,
        "settings",
        recent_activity=logs,
        new_recovery_key=new_key,
    )
    return templates.TemplateResponse(request, "settings.html", ctx)


@app.post("/settings")
def web_update_settings(
    request: Request,
    vault_name: str = Form(...),
    session_timeout_minutes: int = Form(30),
    db: Database = Depends(get_db),
):
    auth = resolve_auth_optional(request, db)
    if not auth:
        return RedirectResponse("/?err=Session+expired", status_code=303)
    user = auth["user"]
    current = dict(user.get("settings", {}))
    current["vault_name"] = vault_name.strip() or current.get("vault_name", "SECRET VAULT")
    current["session_timeout_minutes"] = max(1, min(1440, int(session_timeout_minutes)))
    db.users.update_one({"_id": user["_id"]}, {"$set": {"settings": current, "updated_at": utcnow()}})
    log_audit(db, auth["user_id"], "settings_updated")
    return RedirectResponse("/settings?msg=Settings+saved", status_code=303)


@app.post("/settings/theme")
def web_toggle_theme(
    request: Request,
    next_url: str = Form("/dashboard"),
    db: Database = Depends(get_db),
):
    auth = resolve_auth_optional(request, db)
    if not auth:
        return RedirectResponse("/?err=Session+expired", status_code=303)
    user = auth["user"]
    current = dict(user.get("settings", {}))
    current["theme"] = "light" if current.get("theme", "dark") == "dark" else "dark"
    db.users.update_one({"_id": user["_id"]}, {"$set": {"settings": current, "updated_at": utcnow()}})
    return RedirectResponse(next_url or "/dashboard", status_code=303)


@app.post("/settings/regenerate-recovery")
def web_regenerate_recovery(
    request: Request,
    pin: str = Form(...),
    db: Database = Depends(get_db),
):
    auth = resolve_auth_optional(request, db)
    if not auth:
        return RedirectResponse("/?err=Session+expired", status_code=303)
    user = auth["user"]
    if not verify_secret(pin.strip(), user["pin_hash"]):
        return RedirectResponse("/settings?err=Incorrect+secret+code", status_code=303)
    new_key = generate_recovery_key()
    db.users.update_one(
        {"_id": user["_id"]},
        {"$set": {"recovery_hash": hash_secret(new_key), "updated_at": utcnow()}},
    )
    log_audit(db, auth["user_id"], "recovery_key_regenerated")
    return RedirectResponse(
        f"/settings?new_key={new_key}&msg=New+recovery+key+issued.+Save+it+safely",
        status_code=303,
    )


@app.get("/change-password", response_class=HTMLResponse)
def change_password_page(request: Request, db: Database = Depends(get_db)):
    auth = resolve_auth_optional(request, db)
    if not auth:
        return RedirectResponse("/?err=Please+unlock+your+vault+first", status_code=303)
    return templates.TemplateResponse(request, "change_password.html", _base_ctx(request, auth, "change_password"))


@app.post("/change-password")
def web_change_password(
    request: Request,
    current_pin: str = Form(...),
    new_pin: str = Form(...),
    confirm_pin: str = Form(...),
    db: Database = Depends(get_db),
):
    auth = resolve_auth_optional(request, db)
    if not auth:
        return RedirectResponse("/?err=Session+expired", status_code=303)
    user = auth["user"]
    if not verify_secret(current_pin.strip(), user["pin_hash"]):
        return RedirectResponse("/change-password?err=Current+secret+code+is+incorrect", status_code=303)
    if len(new_pin.strip()) < 4:
        return RedirectResponse("/change-password?err=New+code+must+be+at+least+4+characters", status_code=303)
    if new_pin != confirm_pin:
        return RedirectResponse("/change-password?err=New+secret+codes+do+not+match", status_code=303)

    db.users.update_one(
        {"_id": user["_id"]},
        {"$set": {"pin_hash": hash_secret(new_pin.strip()), "updated_at": utcnow()}},
    )
    db.sessions.update_many(
        {"user_id": auth["user_id"], "token_hash": {"$ne": auth["token_hash"]}},
        {"$set": {"revoked": True, "revoked_reason": "password_changed"}},
    )
    log_audit(db, auth["user_id"], "password_changed")
    return RedirectResponse("/change-password?msg=Secret+code+updated+securely", status_code=303)


@app.get("/vault/export-metadata")
def export_metadata(auth=Depends(require_auth), db: Database = Depends(get_db)):
    user_id = auth["user_id"]
    payload = {
        "app": "SECRET VAULT",
        "exported_at": utcnow().isoformat(),
        "vault_name": auth["user"].get("settings", {}).get("vault_name", "SECRET VAULT"),
        "categories": [serialize_doc(c) for c in db.categories.find({"user_id": user_id})],
        "files": [serialize_doc(f) for f in db.files.find({"user_id": user_id})],
        "notes": [serialize_doc(n) for n in db.notes.find({"user_id": user_id})],
    }
    log_audit(db, user_id, "metadata_exported")
    raw = json.dumps(payload, indent=2, default=str).encode("utf-8")
    return Response(
        content=raw,
        media_type="application/json",
        headers={
            "Content-Disposition": 'attachment; filename="secret-vault-metadata.json"',
            "Cache-Control": "no-store",
        },
    )


@app.get("/vault/backup")
def download_backup(auth=Depends(require_auth), db: Database = Depends(get_db)):
    user_id = auth["user_id"]
    files = [serialize_doc(f) for f in db.files.find({"user_id": user_id})]
    manifest = {
        "format": "secret-vault-backup-v1",
        "exported_at": utcnow().isoformat(),
        "categories": [serialize_doc(c) for c in db.categories.find({"user_id": user_id})],
        "files": files,
        "notes": [serialize_doc(n) for n in db.notes.find({"user_id": user_id})],
    }
    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("manifest.json", json.dumps(manifest, indent=2, default=str))
        for fdoc in files:
            key = fdoc.get("storage_key")
            if key and storage_backend.exists(key):
                zf.writestr(f"files/{key}", storage_backend.read_bytes(key))
    zip_buf.seek(0)
    log_audit(db, user_id, "vault_backup_created", {"file_count": len(files)})
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    return StreamingResponse(
        zip_buf,
        media_type="application/zip",
        headers={
            "Content-Disposition": f'attachment; filename="secret-vault-backup-{stamp}.zip"',
            "Cache-Control": "no-store",
        },
    )


@app.post("/vault/restore")
async def web_restore_backup(
    request: Request,
    backup_file: UploadFile = File(...),
    db: Database = Depends(get_db),
):
    auth = resolve_auth_optional(request, db)
    if not auth:
        return RedirectResponse("/?err=Session+expired", status_code=303)
    user_id = auth["user_id"]
    ensure_default_categories(db, user_id)
    raw = await backup_file.read()
    try:
        zf = zipfile.ZipFile(io.BytesIO(raw), "r")
    except zipfile.BadZipFile:
        return RedirectResponse("/settings?err=Invalid+ZIP+backup+archive", status_code=303)

    restored_files = 0
    restored_notes = 0
    with zf:
        if "manifest.json" not in zf.namelist():
            return RedirectResponse("/settings?err=Backup+missing+manifest.json", status_code=303)
        manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
        if manifest.get("format") != "secret-vault-backup-v1":
            return RedirectResponse("/settings?err=Unsupported+backup+format", status_code=303)

        cat_map = {}
        for cat in manifest.get("categories", []):
            old_id = cat.get("id")
            slug = cat.get("slug")
            existing = db.categories.find_one({"user_id": user_id, "slug": slug})
            if existing:
                cat_map[old_id] = {
                    "id": str(existing["_id"]),
                    "name": existing["name"],
                    "color": existing.get("color", "#6366F1"),
                }
            else:
                res = db.categories.insert_one(
                    {
                        "user_id": user_id,
                        "name": cat.get("name", "Restored Folder"),
                        "slug": slug or f"restored-{uuid.uuid4().hex[:6]}",
                        "color": cat.get("color", "#6366F1"),
                        "description": cat.get("description", ""),
                        "is_default": False,
                        "order": 100,
                        "created_at": utcnow(),
                    }
                )
                cat_map[old_id] = {
                    "id": str(res.inserted_id),
                    "name": cat.get("name", "Restored Folder"),
                    "color": cat.get("color", "#6366F1"),
                }

        others = db.categories.find_one({"user_id": user_id, "slug": "others"})
        fallback = {
            "id": str(others["_id"]) if others else "",
            "name": others["name"] if others else "Others",
            "color": others.get("color", "#64748B") if others else "#64748B",
        }

        for fdoc in manifest.get("files", []):
            old_key = fdoc.get("storage_key")
            member = f"files/{old_key}"
            if not old_key or member not in zf.namelist():
                continue
            if db.files.find_one(
                {"user_id": user_id, "sha256": fdoc.get("sha256"), "name": fdoc.get("name"), "entry_date": fdoc.get("entry_date")}
            ):
                continue
            new_key = str(uuid.uuid4())
            plain_size, sha256_hex = storage_backend.save_bytes(new_key, zf.read(member))
            cm = cat_map.get(fdoc.get("category_id"), fallback)
            now = utcnow()
            db.files.insert_one(
                {
                    "user_id": user_id,
                    "name": sanitize_filename(fdoc.get("name", "restored")),
                    "original_name": sanitize_filename(fdoc.get("original_name", "restored")),
                    "extension": fdoc.get("extension", "bin"),
                    "mime_type": fdoc.get("mime_type", "application/octet-stream"),
                    "file_group": fdoc.get("file_group", "other"),
                    "size": plain_size,
                    "sha256": sha256_hex,
                    "storage_key": new_key,
                    "category_id": cm["id"],
                    "category_name": cm["name"],
                    "category_color": cm["color"],
                    "upload_date": fdoc.get("upload_date", now.strftime("%Y-%m-%d")),
                    "upload_time": fdoc.get("upload_time", now.strftime("%H:%M:%S")),
                    "upload_at": now,
                    "entry_date": fdoc.get("entry_date", now.strftime("%Y-%m-%d")),
                    "description": fdoc.get("description", ""),
                    "notes": fdoc.get("notes", ""),
                    "tags": fdoc.get("tags", []),
                    "is_favorite": bool(fdoc.get("is_favorite", False)),
                    "is_pinned": bool(fdoc.get("is_pinned", False)),
                    "is_trashed": bool(fdoc.get("is_trashed", False)),
                    "trashed_at": None,
                    "last_opened_at": None,
                    "updated_at": now,
                }
            )
            restored_files += 1

        for ndoc in manifest.get("notes", []):
            if db.notes.find_one(
                {"user_id": user_id, "title": ndoc.get("title"), "entry_date": ndoc.get("entry_date"), "content": ndoc.get("content")}
            ):
                continue
            now = utcnow()
            db.notes.insert_one(
                {
                    "user_id": user_id,
                    "title": ndoc.get("title", "Restored Note"),
                    "content": ndoc.get("content", ""),
                    "entry_date": ndoc.get("entry_date", now.strftime("%Y-%m-%d")),
                    "is_pinned": bool(ndoc.get("is_pinned", False)),
                    "created_at": now,
                    "updated_at": now,
                }
            )
            restored_notes += 1

    log_audit(db, user_id, "vault_restored", {"restored_files": restored_files, "restored_notes": restored_notes})
    return RedirectResponse(
        f"/settings?msg=Restored+{restored_files}+file(s)+and+{restored_notes}+note(s)",
        status_code=303,
    )
