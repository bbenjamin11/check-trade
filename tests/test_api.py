from tests.conftest import UA

ROW = ["5 Jan 2026", "Card", "", "€5,00", "", "AMAZON MKTP", "", "", "t1", "", ""]


def test_health(client):
    r = client.get("/api/health")
    assert r.status_code == 200 and r.get_json()["db"] is True


def test_data_requires_login(client):
    assert client.get("/api/load_releve").status_code == 401
    assert client.get("/api/export.csv").status_code == 401


def test_login_not_configured(client):
    r = client.post("/api/auth/login", json={"username": "a", "password": "b"}, headers=UA)
    assert r.status_code == 503


def test_login_wrong_then_lockout(client, repo):
    from services.auth_service import MAX_ATTEMPTS, AuthService

    AuthService.set_credentials(repo, "benjamin", "bon-mot-de-passe")
    for i in range(MAX_ATTEMPTS - 1):
        r = client.post("/api/auth/login", json={"username": "benjamin", "password": "faux"}, headers=UA)
        assert r.status_code == 403
    r = client.post("/api/auth/login", json={"username": "benjamin", "password": "faux"}, headers=UA)
    assert r.status_code == 429
    # même le bon mot de passe est refusé pendant le blocage
    r = client.post("/api/auth/login", json={"username": "benjamin", "password": "bon-mot-de-passe"},
                    headers=UA)
    assert r.status_code == 429


def test_login_ok_and_logout(logged_client):
    assert logged_client.get("/api/auth/status").get_json()["authenticated"] is True
    logged_client.post("/api/auth/logout")
    assert logged_client.get("/api/auth/status").get_json()["authenticated"] is False


def test_password_change_invalidates_session(logged_client, repo):
    from services.auth_service import AuthService

    AuthService.set_credentials(repo, "benjamin", "autre-mot-de-passe")
    assert logged_client.get("/api/load_releve").status_code == 401


def test_load_recategorize_status_manual_export(logged_client, repo):
    assert logged_client.get("/api/load_releve").status_code == 404
    repo.save_rows([ROW], source="test")

    csv_text = logged_client.get("/api/load_releve").get_data(as_text=True)
    assert csv_text.splitlines()[0].endswith(";ID")
    assert "Amazon" in csv_text

    r = logged_client.post("/api/categorie", json={"merchant": "Amazon", "category": "💻 High-Tech"})
    assert r.status_code == 200 and r.get_json()["transactions"] == 1
    assert repo.load_rows()[0][7] == "💻 High-Tech"

    rid = repo.load_rows()[0][10]
    r = logged_client.post("/api/transaction/status", json={"id": rid, "status": "interne"})
    assert r.status_code == 200 and repo.load_rows()[0][9] == "interne"

    r = logged_client.post("/api/transaction/manual", json={
        "date": "2026-02-01", "direction": "out", "amount": 10, "description": "Virement Belfius",
        "category": "🔄 Virement interne / Non-dépense"})
    assert r.status_code == 200 and repo.count() == 2

    r = logged_client.get("/api/export.csv")
    assert r.status_code == 200 and "attachment" in r.headers["Content-Disposition"]


def test_unknown_category_rejected(logged_client):
    r = logged_client.post("/api/categorie", json={"merchant": "X", "category": "Inventée"})
    assert r.status_code == 400


def test_dedupe(logged_client, repo):
    legacy = ROW[:8] + ["", "", ""]
    repo.save_rows([ROW, legacy], source="test")
    r = logged_client.post("/api/maintenance/dedupe")
    assert r.get_json()["removed"] == 1 and repo.count() == 1


def test_data_and_fixed(logged_client, repo):
    assert logged_client.get("/api/data").get_json()["transactions"] == []
    repo.save_rows([ROW], source="test")
    d = logged_client.get("/api/data").get_json()
    t = d["transactions"][0]
    assert t["amount_cents"] == -500 and t["date"] == "2026-01-05" and t["merchant"] == "Amazon"
    assert "❓ Divers" in d["categories"] and d["fixed"] == {"merchants": {}}

    assert logged_client.post("/api/fixed", json={"merchant": "Amazon", "fixed": True}).status_code == 200
    assert logged_client.get("/api/data").get_json()["fixed"]["merchants"] == {"Amazon": True}
    logged_client.post("/api/fixed", json={"merchant": "Amazon", "fixed": None})
    assert logged_client.get("/api/data").get_json()["fixed"]["merchants"] == {}
    assert logged_client.post("/api/fixed", json={"merchant": "", "fixed": True}).status_code == 400


def test_data_requires_login_too(client):
    assert client.get("/api/data").status_code == 401
    assert client.post("/api/fixed", json={"merchant": "x", "fixed": True}).status_code == 401


def test_pwa_public_files(client):
    m = client.get("/manifest.webmanifest")
    assert m.status_code == 200 and m.get_json(force=True)["display"] == "standalone"
    for icon in m.get_json(force=True)["icons"]:
        assert client.get(icon["src"]).status_code == 200
    sw = client.get("/sw.js")
    assert sw.status_code == 200 and "javascript" in sw.mimetype and "/api/" in sw.get_data(as_text=True)
    assert client.get("/installer").status_code == 200
    assert client.get("/offline").status_code == 200
