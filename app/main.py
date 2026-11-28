from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
import shutil
import subprocess
import threading
import time
import uuid
import zipfile
from pathlib import Path, PurePosixPath
from typing import Any

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse
from starlette.background import BackgroundTask
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.middleware.sessions import SessionMiddleware

FILES_ROOT = Path(os.getenv("FILES_ROOT", "/srv/files")).resolve()
STATE_DIR = Path(os.getenv("STATE_DIR", "/var/lib/lyd-files")).resolve()
USER_FILE = STATE_DIR / "admin.json"
SESSION_SECRET = os.getenv("SESSION_SECRET", "")
MAX_UPLOAD_BYTES = int(os.getenv("MAX_UPLOAD_BYTES", str(10 * 1024**3)))
MAX_EDIT_BYTES = int(os.getenv("MAX_EDIT_BYTES", str(1024**2)))
EDITABLE_EXTENSIONS = {".txt", ".md", ".json", ".yaml", ".yml", ".conf", ".ini", ".toml", ".xml", ".csv", ".log", ".py", ".js", ".css", ".html", ".sh", ".env"}
CHUNK_SIZE = 1024 * 1024

if len(SESSION_SECRET) < 24:
    raise RuntimeError("SESSION_SECRET must contain at least 24 characters. Set it in .env.")
FILES_ROOT.mkdir(parents=True, exist_ok=True)
STATE_DIR.mkdir(parents=True, exist_ok=True)

app = FastAPI(title="Lyd Files", version="0.1.0")
app.add_middleware(SessionMiddleware, secret_key=SESSION_SECRET, session_cookie="lyd_session", same_site="lax", https_only=os.getenv("COOKIE_SECURE", "0") == "1", max_age=60 * 60 * 12, path="/",)
app.mount("/static", StaticFiles(directory=Path(__file__).parent / "static"), name="static")

jobs: dict[str, dict[str, Any]] = {}
jobs_lock = threading.Lock()
setup_lock = threading.Lock()
login_attempts: dict[str, list[float]] = {}
LOGIN_WINDOW_SECONDS = 300
LOGIN_MAX_ATTEMPTS = 5


class OperationCancelled(Exception):
    pass


def check_cancelled(job_id: str) -> None:
    with jobs_lock:
        job = jobs.get(job_id)
        cancel_event = job.get("cancel_event") if job else None
    if cancel_event and cancel_event.is_set():
        raise OperationCancelled("Operation cancelled")


def get_user_record() -> dict[str, Any] | None:
    try:
        return json.loads(USER_FILE.read_text("utf-8"))
    except FileNotFoundError:
        return None


def require_user(request: Request) -> str:
    username = request.session.get("username")
    record = get_user_record()
    if not username or not record:
        raise HTTPException(status_code=401, detail="Authentication required")
    if request.session.get("session_version", 1) != record.get("session_version", 1):
        request.session.clear()
        raise HTTPException(status_code=401, detail="Session expired. Please sign in again.")
    return str(username)


def safe_path(relative: str = "") -> Path:
    if "\x00" in relative:
        raise HTTPException(400, "Invalid path")
    parts = PurePosixPath(relative).parts
    if parts and parts[0] == "state":
        raise HTTPException(400, "The application state directory is reserved")
    candidate = (FILES_ROOT / relative).resolve()
    try:
        candidate.relative_to(FILES_ROOT)
    except ValueError:
        raise HTTPException(400, "Path is outside the managed files directory")
    return candidate


def rel(path: Path) -> str:
    return path.relative_to(FILES_ROOT).as_posix()


def password_record(password: str) -> dict[str, str]:
    salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 310_000)
    return {"salt": salt.hex(), "password_hash": digest.hex()}


def verify_password(password: str, record: dict[str, str]) -> bool:
    try:
        salt = bytes.fromhex(record["salt"])
        expected = bytes.fromhex(record["password_hash"])
        actual = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 310_000)
        return hmac.compare_digest(actual, expected)
    except (KeyError, ValueError):
        return False


class Credentials(BaseModel):
    username: str = Field(min_length=3, max_length=48, pattern=r"^[a-zA-Z0-9_.-]+$")
    password: str = Field(min_length=12, max_length=256)


class PasswordChange(BaseModel):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=12, max_length=256)


class FileAction(BaseModel):
    action: str
    paths: list[str] = Field(min_length=1, max_length=500)
    destination: str = ""


class EditRequest(BaseModel):
    path: str
    content: str


@app.middleware("http")
async def security_headers_and_origin_check(request: Request, call_next):
    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        origin = request.headers.get("origin")
        if origin:
            from urllib.parse import urlsplit
            parsed = urlsplit(origin)
            if parsed.netloc.lower() != request.headers.get("host", "").lower():
                return HTMLResponse("Cross-origin request rejected", status_code=403)
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com; style-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com; img-src 'self' data: blob:; media-src 'self' blob:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
    response.headers["Cache-Control"] = "no-store" if request.url.path.startswith("/api/") else "no-cache"
    return response


@app.get("/api/health")
async def health():
    return {"status": "ok"}


@app.get("/api/status")
async def status(request: Request):
    record = get_user_record()
    authenticated = bool(record and request.session.get("username") == record.get("username") and request.session.get("session_version", 1) == record.get("session_version", 1))
    return {"setup_required": record is None, "authenticated": authenticated, "username": request.session.get("username") if authenticated else None}


@app.post("/api/setup")
async def setup(credentials: Credentials, request: Request):
    with setup_lock:
        if USER_FILE.exists():
            raise HTTPException(409, "Administrator account is already configured")
        record = {"username": credentials.username, "session_version": 1, **password_record(credentials.password)}
        temporary = USER_FILE.with_suffix(".tmp")
        temporary.write_text(json.dumps(record), encoding="utf-8")
        os.chmod(temporary, 0o600)
        os.replace(temporary, USER_FILE)
    request.session.clear()
    request.session["username"] = credentials.username
    request.session["session_version"] = record["session_version"]
    return {"ok": True}


@app.post("/api/login")
async def login(credentials: Credentials, request: Request):
    client_ip = request.client.host if request.client else "unknown"
    now = time.monotonic()
    for ip, stamps in list(login_attempts.items()):
        recent = [stamp for stamp in stamps if now - stamp < LOGIN_WINDOW_SECONDS]
        if recent:
            login_attempts[ip] = recent
        else:
            login_attempts.pop(ip, None)
    attempts = [stamp for stamp in login_attempts.get(client_ip, []) if now - stamp < LOGIN_WINDOW_SECONDS]
    login_attempts[client_ip] = attempts
    if len(attempts) >= LOGIN_MAX_ATTEMPTS:
        raise HTTPException(429, "Too many login attempts. Try again in five minutes.")
    record = get_user_record()
    if not record or credentials.username != record.get("username") or not verify_password(credentials.password, record):
        attempts.append(now)
        login_attempts[client_ip] = attempts
        raise HTTPException(401, "Invalid username or password")
    login_attempts.pop(client_ip, None)
    request.session.clear()
    request.session["username"] = credentials.username
    request.session["session_version"] = record.get("session_version", 1)
    return {"ok": True}


@app.post("/api/password")
async def change_password(body: PasswordChange, request: Request, username: str = Depends(require_user)):
    record = get_user_record()
    if not record or not verify_password(body.current_password, record):
        raise HTTPException(400, "Current password is incorrect")
    updated = {
        "username": username,
        "session_version": record.get("session_version", 1) + 1,
        **password_record(body.new_password),
    }
    temporary = USER_FILE.with_suffix(".tmp")
    temporary.write_text(json.dumps(updated), encoding="utf-8")
    os.chmod(temporary, 0o600)
    os.replace(temporary, USER_FILE)
    request.session.clear()
    request.session["username"] = username
    request.session["session_version"] = updated["session_version"]
    return {"ok": True}


@app.post("/api/logout")
async def logout(request: Request, _: str = Depends(require_user)):
    request.session.clear()
    return {"ok": True}


def scan_folder(folder: Path) -> list[dict[str, Any]]:
    items = []
    entries = sorted(folder.iterdir(), key=lambda p: (not p.is_dir(), p.name.casefold()))
    for entry in entries:
        if folder == FILES_ROOT and entry.name == "state":
            continue
        try:
            resolved = entry.resolve(strict=True)
            resolved.relative_to(FILES_ROOT)
            stat = resolved.stat()
            is_dir = resolved.is_dir()
            items.append({"name": entry.name, "path": rel(resolved), "type": "directory" if is_dir else "file", "size": stat.st_size if not is_dir else None, "modified": stat.st_mtime, "extension": resolved.suffix.lower()})
        except (OSError, ValueError):
            continue
    return items


@app.get("/api/files")
async def list_files(
    path: str = "",
    q: str = "",
    offset: int = 0,
    limit: int = 100,
    sort: str = "name",
    order: str = "asc",
    _: str = Depends(require_user),
):
    folder = safe_path(path)
    if not folder.exists() or not folder.is_dir():
        raise HTTPException(404, "Folder not found")
    if offset < 0 or not 1 <= limit <= 500:
        raise HTTPException(400, "Invalid pagination values")
    if sort not in {"name", "size", "modified", "type"} or order not in {"asc", "desc"}:
        raise HTTPException(400, "Invalid sort option")
    try:
        items = await asyncio.to_thread(scan_folder, folder)
    except PermissionError:
        raise HTTPException(403, "Permission denied")
    if q.strip():
        needle = q.strip().casefold()
        items = [item for item in items if needle in item["name"].casefold()]
    reverse = order == "desc"
    if sort == "name":
        items.sort(key=lambda item: (item["type"] != "directory", item["name"].casefold()), reverse=reverse)
    elif sort == "size":
        items.sort(key=lambda item: (item["size"] is None, item["size"] or 0), reverse=reverse)
    elif sort == "modified":
        items.sort(key=lambda item: item["modified"], reverse=reverse)
    else:
        items.sort(key=lambda item: (item["extension"], item["name"].casefold()), reverse=reverse)
    total = len(items)
    page = items[offset:offset + limit]
    return {
        "path": rel(folder),
        "parent": rel(folder.parent) if folder != FILES_ROOT else None,
        "items": page,
        "total": total,
        "offset": offset,
        "limit": limit,
        "has_more": offset + len(page) < total,
    }


@app.post("/api/folder")
async def create_folder(path: str = Form(""), name: str = Form(...), _: str = Depends(require_user)):
    if not name or name in {".", ".."} or "/" in name or "\\" in name:
        raise HTTPException(400, "Invalid folder name")
    parent = safe_path(path)
    if not parent.is_dir():
        raise HTTPException(404, "Parent folder not found")
    target = safe_path((Path(path) / name).as_posix())
    target.mkdir()
    return {"path": rel(target)}


@app.post("/api/upload")
async def upload_files(request: Request, _: str = Depends(require_user)):
    # Parse multipart explicitly: folder uploads may contain thousands of files,
    # and Starlette's small default field/part limits are unsuitable for this route.
    try:
        async with request.form(max_files=10000, max_fields=10000, max_part_size=MAX_UPLOAD_BYTES) as form:
            folder_value = form.get("path", "")
            if not isinstance(folder_value, str):
                raise HTTPException(400, "Invalid upload destination")
            folder = safe_path(folder_value)
            if not folder.is_dir():
                raise HTTPException(400, "Invalid upload destination")

            uploads = form.getlist("files")
            supplied_paths = form.getlist("paths")
            if not uploads or any(not hasattr(item, "read") or not hasattr(item, "filename") for item in uploads):
                raise HTTPException(400, "No files were included in the upload")
            if supplied_paths and len(uploads) != len(supplied_paths):
                raise HTTPException(400, "Upload file/path count does not match")

            results = []
            for index, upload in enumerate(uploads):
                # New clients place the browser's relative folder path in the
                # multipart filename; retain support for the older paths field.
                relative_name = supplied_paths[index] if supplied_paths else (upload.filename or "")
                pure = PurePosixPath(relative_name.replace("\\\\", "/"))
                if pure.is_absolute() or not pure.parts or any(part in {"", ".", ".."} for part in pure.parts):
                    raise HTTPException(400, "Invalid uploaded path")
                target = safe_path((Path(folder_value) / Path(*pure.parts)).as_posix())
                target.parent.mkdir(parents=True, exist_ok=True)
                if target.exists():
                    raise HTTPException(409, f"{relative_name} already exists")
                total = 0
                try:
                    with target.open("xb") as output:
                        while chunk := await upload.read(CHUNK_SIZE):
                            total += len(chunk)
                            if total > MAX_UPLOAD_BYTES:
                                raise HTTPException(413, f"{relative_name} exceeds the per-file upload limit")
                            await asyncio.to_thread(output.write, chunk)
                except Exception:
                    target.unlink(missing_ok=True)
                    raise
                finally:
                    await upload.close()
                results.append(rel(target))
            return {"uploaded": results}
    except HTTPException:
        raise
    except Exception as exc:
        # Return the parser's useful reason rather than FastAPI's generic
        # "There was an error parsing the body" response.
        from starlette.exceptions import HTTPException as StarletteHTTPException
        if isinstance(exc, StarletteHTTPException):
            raise HTTPException(exc.status_code, exc.detail) from exc
        raise HTTPException(400, f"Unable to parse upload: {exc}") from exc



THUMBNAIL_DIR = STATE_DIR / "thumbnails"
THUMBNAIL_DIR.mkdir(parents=True, exist_ok=True)
IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".tif", ".tiff"}
VIDEO_EXTENSIONS = {".mp4", ".webm", ".mov", ".mkv", ".avi", ".m4v"}


def make_thumbnail(target: Path) -> Path:
    key = hashlib.sha256(f"{target}:{target.stat().st_size}:{target.stat().st_mtime_ns}".encode()).hexdigest()
    output = THUMBNAIL_DIR / f"{key}.webp"
    if output.exists():
        return output
    if target.suffix.lower() in IMAGE_EXTENSIONS:
        from PIL import Image, ImageOps
        with Image.open(target) as image:
            image.seek(0)
            image = ImageOps.exif_transpose(image)
            image.thumbnail((360, 240))
            if image.mode not in {"RGB", "RGBA"}:
                image = image.convert("RGBA")
            image.save(output, "WEBP", quality=78, method=4)
    elif target.suffix.lower() in VIDEO_EXTENSIONS:
        subprocess.run(
            ["ffmpeg", "-hide_banner", "-loglevel", "error", "-ss", "00:00:01", "-i", str(target),
             "-frames:v", "1", "-vf", "scale=360:240:force_original_aspect_ratio=decrease",
             "-y", str(output)],
            check=True, capture_output=True, timeout=30,
        )
    else:
        raise HTTPException(415, "No thumbnail is available for this file type")
    return output


@app.get("/api/thumbnail")
async def thumbnail(path: str, _: str = Depends(require_user)):
    target = safe_path(path)
    if not target.is_file() or target.suffix.lower() not in IMAGE_EXTENSIONS | VIDEO_EXTENSIONS:
        raise HTTPException(415, "No thumbnail is available for this file type")
    try:
        output = await asyncio.to_thread(make_thumbnail, target)
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        raise HTTPException(415, "Unable to generate a thumbnail") from exc
    return FileResponse(output, media_type="image/webp")


@app.get("/api/download")
async def download(path: str, _: str = Depends(require_user)):
    target = safe_path(path)
    if not target.is_file():
        raise HTTPException(404, "File not found")
    return FileResponse(target, filename=target.name)


@app.get("/api/preview")
async def preview(path: str, _: str = Depends(require_user)):
    target = safe_path(path)
    if not target.is_file():
        raise HTTPException(404, "File not found")
    return FileResponse(target)


@app.get("/api/edit")
async def read_text(path: str, _: str = Depends(require_user)):
    target = safe_path(path)
    if not target.is_file() or target.suffix.lower() not in EDITABLE_EXTENSIONS:
        raise HTTPException(415, "This file type is not enabled in the editor")
    if target.stat().st_size > MAX_EDIT_BYTES:
        raise HTTPException(413, "File is too large for the editor")
    try:
        return {"path": rel(target), "content": target.read_text("utf-8")}
    except UnicodeDecodeError:
        raise HTTPException(415, "File is not valid UTF-8 text")


@app.put("/api/edit")
async def save_text(body: EditRequest, _: str = Depends(require_user)):
    target = safe_path(body.path)
    if target.suffix.lower() not in EDITABLE_EXTENSIONS:
        raise HTTPException(415, "This file type is not enabled in the editor")
    encoded = body.content.encode("utf-8")
    if len(encoded) > MAX_EDIT_BYTES:
        raise HTTPException(413, "Edited content exceeds the editor size limit")
    if not target.is_file():
        raise HTTPException(404, "File not found")
    temporary = target.with_name(target.name + ".lyd-tmp")
    temporary.write_bytes(encoded)
    os.replace(temporary, target)
    return {"saved": True}


def tree_size(path: Path) -> int:
    if path.is_file():
        return path.stat().st_size
    return sum(p.stat().st_size for p in path.rglob("*") if p.is_file() and not p.is_symlink())


def copy_with_progress(source: Path, destination: Path, job_id: str, total: int, moved: list[int]):
    def update(n: int):
        moved[0] += n
        with jobs_lock:
            jobs[job_id]["completed_bytes"] = moved[0]
            jobs[job_id]["progress"] = min(99, int(moved[0] * 100 / total)) if total else 99
    check_cancelled(job_id)
    if source.is_dir():
        destination.mkdir(parents=True, exist_ok=False)
        try:
            for child in source.iterdir():
                check_cancelled(job_id)
                if child.is_symlink():
                    continue
                copy_with_progress(child, destination / child.name, job_id, total, moved)
        except Exception:
            shutil.rmtree(destination, ignore_errors=True)
            raise
    else:
        destination.parent.mkdir(parents=True, exist_ok=True)
        try:
            with source.open("rb") as src, destination.open("xb") as dst:
                while chunk := src.read(CHUNK_SIZE):
                    check_cancelled(job_id)
                    dst.write(chunk)
                    update(len(chunk))
            shutil.copystat(source, destination, follow_symlinks=False)
        except Exception:
            destination.unlink(missing_ok=True)
            raise


def run_operation(job_id: str, action: str, sources: list[Path], destination: Path):
    try:
        total = sum(tree_size(p) for p in sources)
        moved = [0]
        for source in sources:
            check_cancelled(job_id)
            target = destination / source.name
            if target.exists():
                raise FileExistsError(f"{target.name} already exists at destination")
            copy_with_progress(source, target, job_id, total, moved)
            if action == "move":
                check_cancelled(job_id)
                if source.is_dir():
                    shutil.rmtree(source)
                else:
                    source.unlink()
        with jobs_lock:
            jobs[job_id].update(status="completed", progress=100, completed_bytes=total)
    except OperationCancelled:
        with jobs_lock:
            jobs[job_id].update(status="cancelled", error="Operation cancelled")
    except Exception as exc:
        with jobs_lock:
            jobs[job_id].update(status="failed", error=str(exc), progress=jobs[job_id].get("progress", 0))


@app.post("/api/operations")
async def start_operation(body: FileAction, _: str = Depends(require_user)):
    if body.action not in {"copy", "move", "delete"}:
        raise HTTPException(400, "Unsupported operation")
    sources = [safe_path(p) for p in body.paths]
    if any(not p.exists() or p == FILES_ROOT for p in sources):
        raise HTTPException(404, "One or more selected items do not exist")
    if body.action == "delete":
        def delete_items():
            for source in sources:
                check_cancelled(job_id)
                if source.is_dir():
                    shutil.rmtree(source)
                else:
                    source.unlink()
        job_id = uuid.uuid4().hex
        with jobs_lock:
            jobs[job_id] = {"id": job_id, "action": "delete", "status": "running", "progress": 0, "completed_bytes": 0, "cancel_event": threading.Event()}
        def delete_worker():
            try:
                delete_items()
                with jobs_lock:
                    jobs[job_id].update(status="completed", progress=100)
            except OperationCancelled:
                with jobs_lock:
                    jobs[job_id].update(status="cancelled", error="Operation cancelled")
            except Exception as exc:
                with jobs_lock:
                    jobs[job_id].update(status="failed", error=str(exc))
        threading.Thread(target=delete_worker, daemon=True).start()
        return {"id": job_id}
    destination = safe_path(body.destination)
    if not destination.is_dir():
        raise HTTPException(404, "Destination folder not found")
    for source in sources:
        if destination == source or source in destination.parents:
            raise HTTPException(400, "Cannot copy or move a folder into itself")
    job_id = uuid.uuid4().hex
    with jobs_lock:
        jobs[job_id] = {"id": job_id, "action": body.action, "status": "running", "progress": 0, "completed_bytes": 0, "cancel_event": threading.Event()}
    threading.Thread(target=run_operation, args=(job_id, body.action, sources, destination), daemon=True).start()
    return {"id": job_id}


@app.get("/api/operations/{job_id}")
async def operation_status(job_id: str, _: str = Depends(require_user)):
    with jobs_lock:
        job = jobs.get(job_id)
        if not job:
            raise HTTPException(404, "Operation not found")
        return {key: value for key, value in job.items() if key not in {"cancel_event", "archive_path"}}


@app.post("/api/operations/{job_id}/cancel")
async def cancel_operation(job_id: str, _: str = Depends(require_user)):
    with jobs_lock:
        job = jobs.get(job_id)
        if not job:
            raise HTTPException(404, "Operation not found")
        if job["status"] != "running":
            raise HTTPException(409, "Operation is no longer running")
        event = job.get("cancel_event")
        if event:
            event.set()
        return {"id": job_id, "status": "cancelling"}


def build_archive_job(job_id: str, sources: list[Path], archive_path: Path):
    try:
        total = sum(tree_size(source) for source in sources)
        completed = 0
        with zipfile.ZipFile(archive_path, "w", zipfile.ZIP_DEFLATED, allowZip64=True) as archive_file:
            for source in sources:
                items = [source] if source.is_file() else sorted(source.rglob("*"))
                for item in items:
                    check_cancelled(job_id)
                    if not item.is_file() or item.is_symlink():
                        continue
                    try:
                        item.resolve().relative_to(FILES_ROOT)
                    except ValueError:
                        continue
                    archive_name = item.relative_to(FILES_ROOT).as_posix()
                    info = zipfile.ZipInfo.from_file(item, archive_name)
                    info.compress_type = zipfile.ZIP_DEFLATED
                    with item.open("rb") as source_file, archive_file.open(info, "w") as zipped_file:
                        while chunk := source_file.read(CHUNK_SIZE):
                            check_cancelled(job_id)
                            zipped_file.write(chunk)
                            completed += len(chunk)
                            with jobs_lock:
                                jobs[job_id]["completed_bytes"] = completed
                                jobs[job_id]["progress"] = min(99, int(completed * 100 / total)) if total else 99
        with jobs_lock:
            jobs[job_id].update(status="completed", progress=100, completed_bytes=total)
    except OperationCancelled:
        archive_path.unlink(missing_ok=True)
        with jobs_lock:
            jobs[job_id].update(status="cancelled", error="Archive cancelled")
    except Exception as exc:
        archive_path.unlink(missing_ok=True)
        with jobs_lock:
            jobs[job_id].update(status="failed", error=str(exc))


@app.post("/api/archive")
async def archive(body: FileAction, _: str = Depends(require_user)):
    if body.action != "zip":
        raise HTTPException(400, "Archive action must be zip")
    sources = [safe_path(p) for p in body.paths]
    if not sources or any(not p.exists() or p == FILES_ROOT for p in sources):
        raise HTTPException(404, "One or more selected items do not exist")
    archive_path = STATE_DIR / f"archive-{uuid.uuid4().hex}.zip"
    job_id = uuid.uuid4().hex
    total = sum(tree_size(source) for source in sources)
    with jobs_lock:
        jobs[job_id] = {
            "id": job_id, "action": "zip", "status": "running", "progress": 0,
            "completed_bytes": 0, "total_bytes": total, "archive_path": str(archive_path),
            "cancel_event": threading.Event(),
        }
    threading.Thread(target=build_archive_job, args=(job_id, sources, archive_path), daemon=True).start()
    return {"id": job_id}


@app.get("/api/archive/{job_id}")
async def download_archive(job_id: str, _: str = Depends(require_user)):
    with jobs_lock:
        job = jobs.get(job_id)
        if not job or job.get("action") != "zip":
            raise HTTPException(404, "Archive job not found")
        if job["status"] != "completed":
            raise HTTPException(409, "Archive is not ready")
        archive_path = Path(job["archive_path"])
    return FileResponse(
        archive_path,
        filename="lyd-files.zip",
        media_type="application/zip",
        background=BackgroundTask(archive_path.unlink, missing_ok=True),
    )


@app.get("/", response_class=HTMLResponse)
async def index():
    return (Path(__file__).parent / "static" / "index.html").read_text("utf-8")
