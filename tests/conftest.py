"""
Fixtures communes. Chaque test a sa propre base temporaire (jamais data/check-trade.db).
"""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

# Avant tout import de l'appli : base jetable, cookies http, clé fixe.
os.environ["CHECKTRADE_DB"] = str(Path(tempfile.mkdtemp(prefix="checktrade-")) / "import.db")
os.environ["COOKIE_SECURE"] = "0"
os.environ["FLASK_SECRET_KEY"] = "test-secret"

UA = {"User-Agent": "Mozilla/5.0 (pytest)"}


@pytest.fixture
def db_file(tmp_path, monkeypatch):
    path = tmp_path / "test.db"
    monkeypatch.setenv("CHECKTRADE_DB", str(path))
    return path


@pytest.fixture
def repo(db_file):
    from db.connection import connect
    from db.repository import Repository

    conn = connect(db_file)
    yield Repository(conn)
    conn.close()


@pytest.fixture
def app(db_file, monkeypatch):
    import app as app_module
    import controllers.api_controller as api
    import services.auth_service as auth_mod

    monkeypatch.setattr(auth_mod, "MIN_DELAY_BETWEEN_ATTEMPTS", 0)
    auth_mod.AuthService()._attempts.clear()
    api.security._request_log.clear()
    app_module.app.config["TESTING"] = True
    return app_module.app


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def logged_client(client, repo):
    from services.auth_service import AuthService

    AuthService.set_credentials(repo, "benjamin", "motdepasse-test")
    r = client.post("/api/auth/login", json={"username": "benjamin", "password": "motdepasse-test"},
                    headers=UA)
    assert r.status_code == 200, r.get_json()
    return client
