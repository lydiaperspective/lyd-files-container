from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
import shutil
import subprocess
import threading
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
app.add_middleware(SessionMiddleware, secret_key=SESSION_SECRET, session_cookie="lyd_session", same_site="lax", https_only=os.getenv("COOKIE_SECURE", "0") == "1", max_age=60 * 60 * 12)
app.mount("/static", StaticFiles(directory=Path(__file__).parent / "static"), name="static")

jobs: dict[str, dict[str, Any]] = {}
jobs_lock = threading.Lock()
setup_lock = threading.Lock()


def get_user_record() -> dict[str, Any] | None:
    try:
        return json.loads(USER_FILE.read_text("utf-8"))
    except FileNotFoundError:
        return None


def require_user(request: Request) -> str:
    username = request.session.get("username")
    if not username or not get_user_record():
        raise HTTPException(status_code=401, detail="Authentication required")
    return str(username)


def safe_path(relative: str = "") -> Path:
    if "\x00" in relative:
        raise HTTPException(400, "Invalid path")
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


class FileAction(BaseModel):
    action: str
    paths: list[str] = Field(min_length=1, max_length=500)
    destination: str = ""


class EditRequest(BaseModel):
    path: str
    content: str


@app.get("/api/health")
async def health():
    return {"status": "ok"}


@app.get("/api/status")
async def status(request: Request):
    record = get_user_record()
    return {"setup_required": record is None, "authenticated": bool(request.session.get("username") and record), "username": request.session.get("username") if record else None}


@app.post("/api/setup")
async def setup(credentials: Credentials, request: Request):
    with setup_lock:
        if USER_FILE.exists():
            raise HTTPException(409, "Administrator account is already configured")
        record = {"username": credentials.username, **password_record(credentials.password)}
        temporary = USER_FILE.with_suffix(".tmp")
        temporary.write_text(json.dumps(record), encoding="utf-8")
        os.chmod(temporary, 0o600)
        os.replace(temporary, USER_FILE)
    request.session["username"] = credentials.username
    return {"ok": True}


@app.post("/api/login")
async def login(credentials: Credentials, request: Request):
    record = get_user_record()
    if not record or credentials.username != record.get("username") or not verify_password(credentials.password, record):
        raise HTTPException(401, "Invalid username or password")
    request.session.clear()
    request.session["username"] = credentials.username
    return {"ok": True}


@app.post("/api/logout")
async def logout(request: Request, _: str = Depends(require_user)):
    request.session.clear()
    return {"ok": True}


def scan_folder(folder: Path) -> list[dict[str, Any]]:
    items = []
    entries = sorted(folder.iterdir(), key=lambda p: (not p.is_dir(), p.name.casefold()))
    for entry in entries:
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
async def list_files(path: str = "", _: str = Depends(require_user)):
    folder = safe_path(path)
    if not folder.exists() or not folder.is_dir():
        raise HTTPException(404, "Folder not found")
    try:
        items = await asyncio.to_thread(scan_folder, folder)
    except PermissionError:
        raise HTTPException(403, "Permission denied")
    return {"path": rel(folder), "parent": rel(folder.parent) if folder != FILES_ROOT else None, "items": items}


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
async def upload_files(path: str = Form(""), files: list[UploadFile] = File(...), paths: list[str] = Form(...), _: str = Depends(require_user)):
    folder = safe_path(path)
    if not folder.is_dir() or len(files) != len(paths):
        raise HTTPException(400, "Invalid upload destination or file paths")
    results = []
    for upload, relative_name in zip(files, paths):
        pure = PurePosixPath(relative_name)
        if pure.is_absolute() or any(part in {"", ".", ".."} for part in pure.parts):
            raise HTTPException(400, "Invalid uploaded path")
        target = safe_path((Path(path) / Path(*pure.parts)).as_posix())
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists():
            raise HTTPException(409, f"{relative_name} already exists")
        total = 0
        try:
            with target.open("xb") as output:
                while chunk := await upload.read(CHUNK_SIZE):
                    total += len(chunk)
                    if total > MAX_UPLOAD_BYTES:
                        raise HTTPException(413, f"{upload.filename} exceeds the per-file upload limit")
                    await asyncio.to_thread(output.write, chunk)
        except Exception:
            target.unlink(missing_ok=True)
            raise
        finally:
            await upload.close()
        results.append(rel(target))
    return {"uploaded": results}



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
    if source.is_dir():
        destination.mkdir(parents=True, exist_ok=False)
        for child in source.iterdir():
            if child.is_symlink():
                continue
            copy_with_progress(child, destination / child.name, job_id, total, moved)
    else:
        destination.parent.mkdir(parents=True, exist_ok=True)
        with source.open("rb") as src, destination.open("xb") as dst:
            while chunk := src.read(CHUNK_SIZE):
                dst.write(chunk)
                update(len(chunk))
        shutil.copystat(source, destination, follow_symlinks=False)


def run_operation(job_id: str, action: str, sources: list[Path], destination: Path):
    try:
        total = sum(tree_size(p) for p in sources)
        moved = [0]
        for source in sources:
            target = destination / source.name
            if target.exists():
                raise FileExistsError(f"{target.name} already exists at destination")
            copy_with_progress(source, target, job_id, total, moved)
            if action == "move":
                if source.is_dir():
                    shutil.rmtree(source)
                else:
                    source.unlink()
        with jobs_lock:
            jobs[job_id].update(status="completed", progress=100, completed_bytes=total)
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
                if source.is_dir():
                    shutil.rmtree(source)
                else:
                    source.unlink()
        job_id = uuid.uuid4().hex
        with jobs_lock:
            jobs[job_id] = {"id": job_id, "action": "delete", "status": "running", "progress": 0, "completed_bytes": 0}
        def delete_worker():
            try:
                delete_items()
                with jobs_lock:
                    jobs[job_id].update(status="completed", progress=100)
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
        jobs[job_id] = {"id": job_id, "action": body.action, "status": "running", "progress": 0, "completed_bytes": 0}
    threading.Thread(target=run_operation, args=(job_id, body.action, sources, destination), daemon=True).start()
    return {"id": job_id}


@app.get("/api/operations/{job_id}")
async def operation_status(job_id: str, _: str = Depends(require_user)):
    with jobs_lock:
        job = jobs.get(job_id)
        if not job:
            raise HTTPException(404, "Operation not found")
        return dict(job)


@app.post("/api/archive")
async def archive(body: FileAction, _: str = Depends(require_user)):
    if body.action != "zip":
        raise HTTPException(400, "Archive action must be zip")
    sources = [safe_path(p) for p in body.paths]
    if not sources or any(not p.exists() for p in sources):
        raise HTTPException(404, "One or more selected items do not exist")
    archive_path = STATE_DIR / f"archive-{uuid.uuid4().hex}.zip"
    def build_archive():
        with zipfile.ZipFile(archive_path, "w", zipfile.ZIP_DEFLATED, allowZip64=True) as archive_file:
            for source in sources:
                if source.is_dir():
                    for item in source.rglob("*"):
                        if item.is_file() and not item.is_symlink():
                            try:
                                item.resolve().relative_to(FILES_ROOT)
                            except ValueError:
                                continue
                            archive_file.write(item, item.relative_to(FILES_ROOT))
                else:
                    archive_file.write(source, source.relative_to(FILES_ROOT))
    await asyncio.to_thread(build_archive)
    return FileResponse(
        archive_path,
        filename="lyd-files.zip",
        media_type="application/zip",
        background=BackgroundTask(archive_path.unlink, missing_ok=True),
    )


@app.get("/", response_class=HTMLResponse)
async def index():
    return (Path(__file__).parent / "static" / "index.html").read_text("utf-8")
