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
