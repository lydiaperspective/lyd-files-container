import os

os.environ.setdefault("SESSION_SECRET", "test-session-secret-that-is-long-enough")
os.environ.setdefault("FILES_ROOT", "/tmp/lyd-test-files")
os.environ.setdefault("STATE_DIR", "/tmp/lyd-test-state")

import pytest
from fastapi.testclient import TestClient

from app import main


@pytest.fixture
def client(tmp_path, monkeypatch):
    files_root = tmp_path / "files"
    state_dir = tmp_path / "state"
    files_root.mkdir()
    state_dir.mkdir()
    monkeypatch.setattr(main, "FILES_ROOT", files_root)
    monkeypatch.setattr(main, "STATE_DIR", state_dir)
    monkeypatch.setattr(main, "USER_FILE", state_dir / "admin.json")
    with main.jobs_lock:
        main.jobs.clear()
    main.login_attempts.clear()
    with TestClient(main.app) as test_client:
        yield test_client


def setup_admin(client):
    response = client.post(
        "/api/setup",
        json={"username": "administrator", "password": "correct-horse-battery-staple"},
    )
    assert response.status_code == 200
