from fastapi import HTTPException

from app import main


def setup_admin(client):
    response = client.post(
        "/api/setup",
        json={"username": "administrator", "password": "correct-horse-battery-staple"},
    )
    assert response.status_code == 200


def test_first_run_admin_setup_and_login(client):
    assert client.get("/api/status").json()["setup_required"] is True
    assert client.get("/api/files").status_code == 401
    setup_admin(client)
    status = client.get("/api/status").json()
    assert status["authenticated"] is True
    assert status["username"] == "administrator"
    assert client.post(
        "/api/setup",
        json={"username": "another", "password": "correct-horse-battery-staple"},
    ).status_code == 409
    assert client.post("/api/logout").status_code == 200
    assert client.post(
        "/api/login",
        json={"username": "administrator", "password": "correct-horse-battery-staple"},
    ).status_code == 200


def test_path_traversal_is_rejected(client):
    with __import__("pytest").raises(HTTPException):
        main.safe_path("../../etc/passwd")


def test_application_state_directory_is_hidden_and_reserved(client):
    setup_admin(client)
    state_dir = main.FILES_ROOT / "state"
    state_dir.mkdir()
    (state_dir / "admin.json").write_text("private")

    listing = client.get("/api/files")
    assert listing.status_code == 200
    assert all(item["name"] != "state" for item in listing.json()["items"])

    with __import__("pytest").raises(HTTPException):
        main.safe_path("state/admin.json")
    assert client.get("/api/files", params={"path": "state"}).status_code == 400


def test_upload_and_text_editor(client):
    setup_admin(client)
    response = client.post(
        "/api/upload",
        data={"path": "", "paths": "notes.json"},
        files={"files": ("notes.json", b'{"ok": true}', "application/json")},
    )
    assert response.status_code == 200
    text = client.get("/api/edit", params={"path": "notes.json"})
    assert text.json()["content"] == '{"ok": true}'
    saved = client.put(
        "/api/edit",
        json={"path": "notes.json", "content": '{"saved": true}'},
    )
    assert saved.status_code == 200
    assert (main.FILES_ROOT / "notes.json").read_text() == '{"saved": true}'


def test_upload_does_not_overwrite_existing_file(client):
    setup_admin(client)
    (main.FILES_ROOT / "same.txt").write_text("original")
    response = client.post(
        "/api/upload",
        data={"path": "", "paths": "same.txt"},
        files={"files": ("same.txt", b"replacement", "text/plain")},
    )
    assert response.status_code == 409
    assert (main.FILES_ROOT / "same.txt").read_text() == "original"


def test_copy_operation_reports_completion(client):
    import time

    setup_admin(client)
    (main.FILES_ROOT / "source.txt").write_text("copy me")
    (main.FILES_ROOT / "destination").mkdir()
    response = client.post(
        "/api/operations",
        json={"action": "copy", "paths": ["source.txt"], "destination": "destination"},
    )
    assert response.status_code == 200
    job_id = response.json()["id"]
    for _ in range(100):
        job = client.get(f"/api/operations/{job_id}").json()
        if job["status"] != "running":
            break
        time.sleep(0.02)
    assert job["status"] == "completed"
    assert (main.FILES_ROOT / "destination" / "source.txt").read_text() == "copy me"


def test_file_listing_search_and_pagination(client):
    setup_admin(client)
    for name in ["alpha.txt", "beta.txt", "gamma.json", "delta.md", "epsilon.log"]:
        (main.FILES_ROOT / name).write_text(name)
    first = client.get("/api/files", params={"limit": 2, "offset": 0})
    assert first.status_code == 200
    payload = first.json()
    assert payload["total"] == 5
    assert len(payload["items"]) == 2
    assert payload["has_more"] is True
    second = client.get("/api/files", params={"limit": 2, "offset": 2})
    assert second.status_code == 200
    assert len(second.json()["items"]) == 2
    assert second.json()["has_more"] is True
    filtered = client.get("/api/files", params={"q": "GAMMA"})
    assert filtered.status_code == 200
    assert [item["name"] for item in filtered.json()["items"]] == ["gamma.json"]


def test_login_rate_limit(client):
    for _ in range(main.LOGIN_MAX_ATTEMPTS):
        response = client.post(
            "/api/login",
            json={"username": "administrator", "password": "incorrect-password"},
        )
        assert response.status_code == 401
    blocked = client.post(
        "/api/login",
        json={"username": "administrator", "password": "incorrect-password"},
    )
    assert blocked.status_code == 429


def test_cancel_operation_endpoint(client):
    setup_admin(client)
    job_id = "cancel-test"
    cancel_event = __import__("threading").Event()
    with main.jobs_lock:
        main.jobs[job_id] = {
            "id": job_id,
            "action": "copy",
            "status": "running",
            "progress": 20,
            "completed_bytes": 20,
            "cancel_event": cancel_event,
        }
    response = client.post(f"/api/operations/{job_id}/cancel")
    assert response.status_code == 200
    assert response.json()["status"] == "cancelling"
    assert cancel_event.is_set()
    status = client.get(f"/api/operations/{job_id}")
    assert status.status_code == 200
    assert "cancel_event" not in status.json()


def test_cross_origin_mutation_is_rejected(client):
    response = client.post(
        "/api/setup",
        headers={"Origin": "https://attacker.invalid"},
        json={"username": "administrator", "password": "correct-horse-battery-staple"},
    )
    assert response.status_code == 403


def test_security_headers_and_sorting(client):
    setup_admin(client)
    (main.FILES_ROOT / "z-last.txt").write_text("z")
    (main.FILES_ROOT / "a-first.txt").write_text("a")
    response = client.get("/api/files", params={"sort": "name", "order": "desc"})
    assert response.status_code == 200
    assert response.json()["items"][0]["name"] == "z-last.txt"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert "frame-ancestors 'none'" in response.headers["content-security-policy"]


def test_password_change_revokes_other_sessions(client):
    from fastapi.testclient import TestClient

    setup_admin(client)
    other_session = TestClient(main.app)
    login = other_session.post(
        "/api/login",
        json={"username": "administrator", "password": "correct-horse-battery-staple"},
    )
    assert login.status_code == 200

    changed = client.post(
        "/api/password",
        json={
            "current_password": "correct-horse-battery-staple",
            "new_password": "new-strong-password-456",
        },
    )
    assert changed.status_code == 200
    assert client.get("/api/files").status_code == 200
    assert other_session.get("/api/files").status_code == 401

    client.post("/api/logout")
    assert client.post(
        "/api/login",
        json={"username": "administrator", "password": "correct-horse-battery-staple"},
    ).status_code == 401
    assert client.post(
        "/api/login",
        json={"username": "administrator", "password": "new-strong-password-456"},
    ).status_code == 200
    other_session.close()



def test_zip_archive_runs_as_progress_job(client):
    import time
    import zipfile
    from io import BytesIO

    setup_admin(client)
    (main.FILES_ROOT / "large.txt").write_bytes(b"zip me" * 10000)
    started = client.post("/api/archive", json={"action": "zip", "paths": ["large.txt"]})
    assert started.status_code == 200
    job_id = started.json()["id"]

    for _ in range(200):
        job = client.get(f"/api/operations/{job_id}").json()
        if job["status"] != "running":
            break
        time.sleep(0.01)

    assert job["status"] == "completed"
    assert job["progress"] == 100
    assert job["completed_bytes"] == (main.FILES_ROOT / "large.txt").stat().st_size
    assert "archive_path" not in job

    response = client.get(f"/api/archive/{job_id}")
    assert response.status_code == 200
    with zipfile.ZipFile(BytesIO(response.content)) as archive_file:
        assert archive_file.read("large.txt") == (main.FILES_ROOT / "large.txt").read_bytes()



def test_folder_upload_preserves_relative_paths(client):
    setup_admin(client)
    response = client.post(
        "/api/upload",
        data={"path": ""},
        files=[
            ("files", ("Holiday/Photos/one.jpg", b"image-one", "image/jpeg")),
            ("files", ("Holiday/notes.txt", b"trip notes", "text/plain")),
        ],
    )
    assert response.status_code == 200, response.text
    assert (main.FILES_ROOT / "Holiday" / "Photos" / "one.jpg").read_bytes() == b"image-one"
    assert (main.FILES_ROOT / "Holiday" / "notes.txt").read_text() == "trip notes"


def test_upload_supports_large_multipart_file_without_paths_field(client):
    setup_admin(client)
    payload = b"x" * (2 * 1024 * 1024)
    response = client.post(
        "/api/upload",
        data={"path": ""},
        files=[("files", ("large.bin", payload, "application/octet-stream"))],
    )
    assert response.status_code == 200, response.text
    assert (main.FILES_ROOT / "large.bin").read_bytes() == payload
