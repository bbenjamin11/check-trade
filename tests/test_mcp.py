"""Connecteur IA : OAuth (PKCE), protocole MCP, outils de lecture et de classement."""

import base64
import hashlib
import re
import secrets
from urllib.parse import parse_qs, urlsplit

import pytest

from tests.conftest import UA

REDIRECT = "https://claude.ai/api/mcp/auth_callback"


def rows():
    def r(d, desc, out="", inn="", tid=""):
        return [d, "Card", inn, out, "", desc, "", "", tid, "", ""]
    return [
        r("5 Jan 2026", "PAYPAL *STEAMGAMES", out="€12,00", tid="a1"),
        r("6 Feb 2026", "PAYPAL *STEAMGAMES", out="€8,00", tid="a2"),
        r("7 Feb 2026", "XYZ INCONNU SPRL", out="€30,00", tid="a3"),
        r("8 Feb 2026", "AMZN Mktp BE*2K41", out="€20,00", tid="a4"),
    ]


@pytest.fixture
def owner(repo, monkeypatch):
    from services.auth_service import AuthService

    monkeypatch.setenv("AUTH_RATE_LIMIT", "0")
    AuthService.set_credentials(repo, "benjamin", "motdepasse-test")
    from parser import recategorize_rows

    repo.save_rows(recategorize_rows(rows()), source="test")
    return repo


def pkce():
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


def connect_claude(client) -> str:
    """Parcours complet comme claude.ai : enregistrement, consentement (mot de passe), jeton."""
    meta = client.get("/.well-known/oauth-authorization-server").get_json()
    assert meta["code_challenge_methods_supported"] == ["S256"]
    reg = client.post("/oauth/register", json={"client_name": "Claude", "redirect_uris": [REDIRECT],
                                                "token_endpoint_auth_method": "none"})
    assert reg.status_code == 201
    client_id = reg.get_json()["client_id"]
    verifier, challenge = pkce()
    page = client.get("/oauth/authorize", query_string={
        "client_id": client_id, "redirect_uri": REDIRECT, "response_type": "code", "state": "xyz",
        "code_challenge": challenge, "code_challenge_method": "S256"})
    assert page.status_code == 200 and "Claude" in page.get_data(as_text=True)
    nonce = re.search(r'name="nonce" value="([^"]+)"', page.get_data(as_text=True)).group(1)
    r = client.post("/oauth/authorize", data={"nonce": nonce, "decision": "approve",
                                              "username": "benjamin", "password": "motdepasse-test"}, headers=UA)
    assert r.status_code == 302, r.get_data(as_text=True)
    q = parse_qs(urlsplit(r.headers["Location"]).query)
    assert q["state"] == ["xyz"]
    tok = client.post("/oauth/token", data={"grant_type": "authorization_code", "code": q["code"][0],
                                            "redirect_uri": REDIRECT, "code_verifier": verifier, "client_id": client_id})
    assert tok.status_code == 200, tok.get_json()
    data = tok.get_json()
    # code à usage unique : rejoué → refusé et connexion révoquée
    again = client.post("/oauth/token", data={"grant_type": "authorization_code", "code": q["code"][0],
                                              "redirect_uri": REDIRECT, "code_verifier": verifier, "client_id": client_id})
    assert again.status_code == 400
    assert call(client, data["access_token"], "get_overview").status_code == 401
    # nouvelle autorisation propre
    return connect_claude_again(client, client_id)


def connect_claude_again(client, client_id) -> str:
    verifier, challenge = pkce()
    page = client.get("/oauth/authorize", query_string={
        "client_id": client_id, "redirect_uri": REDIRECT, "response_type": "code",
        "code_challenge": challenge, "code_challenge_method": "S256"})
    text = page.get_data(as_text=True)
    assert 'name="password"' not in text  # session ouverte au premier passage : plus de mot de passe
    nonce = re.search(r'name="nonce" value="([^"]+)"', text).group(1)
    r = client.post("/oauth/authorize", data={"nonce": nonce, "decision": "approve"})
    code = parse_qs(urlsplit(r.headers["Location"]).query)["code"][0]
    tok = client.post("/oauth/token", data={"grant_type": "authorization_code", "code": code,
                                            "redirect_uri": REDIRECT, "code_verifier": verifier, "client_id": client_id})
    return tok.get_json()["access_token"]


def rpc(client, token, method, params=None, msg_id=1):
    return client.post("/mcp", json={"jsonrpc": "2.0", "id": msg_id, "method": method, "params": params or {}},
                       headers={"Authorization": f"Bearer {token}"})


def call(client, token, name, **args):
    return rpc(client, token, "tools/call", {"name": name, "arguments": args})


def result(resp):
    body = resp.get_json()
    assert "result" in body, body
    return body["result"]


def test_unauthenticated_mcp_points_to_metadata(client, owner):
    r = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    assert r.status_code == 401
    assert "oauth-protected-resource" in r.headers["WWW-Authenticate"]
    meta = client.get("/.well-known/oauth-protected-resource/mcp").get_json()
    assert meta["resource"].endswith("/mcp")


def test_wrong_password_on_consent(client, owner):
    reg = client.post("/oauth/register", json={"redirect_uris": [REDIRECT], "token_endpoint_auth_method": "none"})
    _, challenge = pkce()
    page = client.get("/oauth/authorize", query_string={
        "client_id": reg.get_json()["client_id"], "redirect_uri": REDIRECT, "response_type": "code",
        "code_challenge": challenge, "code_challenge_method": "S256"})
    nonce = re.search(r'name="nonce" value="([^"]+)"', page.get_data(as_text=True)).group(1)
    r = client.post("/oauth/authorize", data={"nonce": nonce, "decision": "approve",
                                              "username": "benjamin", "password": "faux"})
    assert r.status_code == 403 and "Identifiants incorrects" in r.get_data(as_text=True)


def test_bad_redirect_is_not_followed(client, owner):
    reg = client.post("/oauth/register", json={"redirect_uris": [REDIRECT], "token_endpoint_auth_method": "none"})
    r = client.get("/oauth/authorize", query_string={"client_id": reg.get_json()["client_id"],
                                                     "redirect_uri": "https://evil.example/cb", "response_type": "code"})
    assert r.status_code == 400
    assert client.post("/oauth/register", json={"redirect_uris": ["http://evil.example/cb"]}).status_code == 400


def test_full_flow_tools_and_revocation(client, owner):
    token = connect_claude(client)
    init = result(rpc(client, token, "initialize", {"protocolVersion": "2025-06-18"}))
    assert init["serverInfo"]["name"] == "check-trade"
    names = {t["name"] for t in result(rpc(client, token, "tools/list"))["tools"]}
    assert {"get_overview", "list_uncategorized", "set_merchant_categories", "compare_periods"} <= names

    ov = result(call(client, token, "get_overview"))["structuredContent"]
    assert ov["transactions"] == 4

    unc = result(call(client, token, "list_uncategorized"))["structuredContent"]
    merchants = {m["merchant"] for m in unc["merchants"]}
    assert merchants  # au moins un marchand non classé
    target = sorted(merchants)[0]

    # dry run : rien ne change
    dry = result(call(client, token, "set_merchant_categories",
                      assignments=[{"merchant": target, "category": "jeux video"}]))["structuredContent"]
    assert dry["dry_run"] is True and dry["assignments"][0]["category"] == "🎮 Jeux vidéo"
    assert dry["assignments"][0]["would_change"] >= 1
    still = result(call(client, token, "list_uncategorized"))["structuredContent"]
    assert target in {m["merchant"] for m in still["merchants"]}

    done = result(call(client, token, "set_merchant_categories", dry_run=False,
                       assignments=[{"merchant": target, "category": "🎮 Jeux vidéo"}]))["structuredContent"]
    assert done["total_transactions_changed"] >= 1
    rule = owner.conn.execute("SELECT source FROM merchant_rules WHERE pattern = ?", (target.upper(),)).fetchone()
    assert rule["source"] == "mcp"
    after = result(call(client, token, "list_uncategorized"))["structuredContent"]
    assert target not in {m["merchant"] for m in after["merchants"]}

    # erreurs lisibles
    bad = result(call(client, token, "set_merchant_categories",
                      assignments=[{"merchant": target, "category": "N'existe pas"}]))
    assert bad["isError"] and "Valid categories" in bad["content"][0]["text"]
    assert result(call(client, token, "search_transactions", foo=1))["isError"]

    s = result(call(client, token, "search_transactions", text="amzn"))["structuredContent"]
    assert s["total"] == 1
    tid = s["transactions"][0]["id"]
    st = result(call(client, token, "set_transaction_status", transaction_id=tid, status="interne"))
    assert not st["isError"]
    assert result(call(client, token, "set_fixed_expense", merchant=target, fixed="yes"))["isError"] is False
    for name in ("list_categories", "get_spending_summary", "compare_periods", "get_monthly_trend",
                 "get_top_merchants"):
        assert result(call(client, token, name))["isError"] is False, name
    assert result(call(client, token, "get_merchant_details", merchant=target))["isError"] is False

    # journal + révocation depuis l'appli
    n = owner.conn.execute("SELECT COUNT(*) FROM mcp_audit").fetchone()[0]
    assert n >= 10
    lst = client.get("/api/mcp/connections").get_json()
    assert len(lst["connections"]) == 1 and lst["activity"]
    gid = lst["connections"][0]["id"]
    assert client.post(f"/api/mcp/connections/{gid}/revoke").status_code == 200
    assert call(client, token, "get_overview").status_code == 401


def test_connections_require_login(client, owner):
    assert client.get("/api/mcp/connections").status_code == 401


def test_mcp_can_be_disabled(client, owner, monkeypatch):
    monkeypatch.setenv("MCP_ENABLED", "0")
    assert client.post("/mcp", json={}).status_code == 404
    assert client.get("/.well-known/oauth-authorization-server").status_code == 404


def test_import_belfius_statement(client, owner):
    token = connect_claude(client)
    stmt = {
        "statement_label": "Belfius 2026-03",
        "opening_balance_eur": 1000.0,
        "closing_balance_eur": 2865.5,
        "transactions": [
            {"date": "2026-03-02", "amount_eur": -54.2, "description": "Boutique Zorglub",
             "details": "ACHAT BANCONTACT ZORGLUB", "category": "jeux video"},
            {"date": "2026-03-05", "amount_eur": 2500.0, "description": "Employeur SA", "details": "SALAIRE MARS"},
            {"date": "2026-03-10", "amount_eur": -500.0, "description": "Benjamin Trade Republic", "internal": True},
            {"date": "2026-03-12", "amount_eur": -80.3, "description": "Engie Electrabel"},
        ],
    }
    # solde faux → refusé, rien d'importé
    bad = result(call(client, token, "import_transactions", **{**stmt, "closing_balance_eur": 2800.0}))
    assert bad["isError"] and "balance check failed" in bad["content"][0]["text"]

    dry = result(call(client, token, "import_transactions", **stmt))["structuredContent"]
    assert dry["dry_run"] and dry["to_import"] == 4 and dry["skipped_duplicates"] == 0
    assert dry["new_merchant_rules"] == [{"merchant": "BOUTIQUE ZORGLUB", "category": "🎮 Jeux vidéo"}]
    assert owner.conn.execute("SELECT COUNT(*) FROM transactions").fetchone()[0] == 4  # rien écrit

    done = result(call(client, token, "import_transactions", dry_run=False, **stmt))["structuredContent"]
    assert done["import_id"] and done["to_import"] == 4
    rows = owner.conn.execute("SELECT * FROM v_transactions WHERE account = 'belfius' ORDER BY date").fetchall()
    assert [r["amount_cents"] for r in rows] == [-5420, 250000, -50000, -8030]
    assert rows[-1]["balance_cents"] == 286550 and rows[0]["note"] == "ACHAT BANCONTACT ZORGLUB"
    assert rows[0]["category"] == "🎮 Jeux vidéo" and rows[2]["status"] == "interne"

    # réimport du même relevé : tout est ignoré
    again = result(call(client, token, "import_transactions", dry_run=False, **stmt))["structuredContent"]
    assert again["to_import"] == 0 and again["skipped_duplicates"] == 4

    # visible dans l'appli et les outils, statut modifiable sur le bon compte
    data = client.get("/api/data").get_json()
    assert {a["code"] for a in data["accounts"]} == {"tr", "belfius"}
    assert any(t["account"] == "belfius" for t in data["transactions"])
    s = result(call(client, token, "search_transactions", text="engie"))["structuredContent"]
    assert s["total"] == 1 and s["transactions"][0]["account"] == "belfius"
    tid = s["transactions"][0]["id"]
    assert client.post("/api/transaction/status", json={"id": tid, "status": "annulee"}).status_code == 200
    assert owner.conn.execute("SELECT status FROM transactions WHERE id = ?", (tid,)).fetchone()[0] == "annulee"

    # annulation de l'import depuis l'appli
    imps = client.get("/api/imports").get_json()["imports"]
    assert imps[0]["id"] == done["import_id"] and imps[0]["rows_left"] == 4
    assert client.post(f"/api/imports/{done['import_id']}/undo").json["deleted"] == 4
    assert client.post(f"/api/imports/{done['import_id']}/undo").status_code == 404
    assert owner.conn.execute("SELECT COUNT(*) FROM transactions").fetchone()[0] == 4


def test_budgets_via_mcp_and_app(client, owner):
    token = connect_claude(client)
    dry = result(call(client, token, "set_budgets", budgets=[{"category": "jeux video", "monthly_eur": 30}]))
    assert not dry["isError"] and dry["structuredContent"]["changes"][0]["new_eur"] == 30
    assert client.get("/api/data").get_json()["budgets"] == {}
    done = result(call(client, token, "set_budgets", dry_run=False,
                       budgets=[{"category": "🎮 Jeux vidéo", "monthly_eur": 30}]))["structuredContent"]
    assert done["total_monthly_budget_eur"] == 30
    assert client.get("/api/data").get_json()["budgets"] == {"🎮 Jeux vidéo": 3000}
    st = result(call(client, token, "get_budgets", month="2026-02"))["structuredContent"]
    assert st["budgets"][0]["category"] == "🎮 Jeux vidéo" and st["budgets"][0]["budget_eur"] == 30
    assert st["budgets"][0]["state"] in ("on_track", "ahead_of_pace", "over_budget")
    assert result(call(client, token, "set_budgets", budgets=[{"category": "jeux video"}]))["isError"]

    # depuis l'appli
    r = client.post("/api/budgets", json={"budgets": {"🎮 Jeux vidéo": None, "❓ Divers": 5000}})
    assert r.status_code == 200 and r.get_json()["budgets"] == {"❓ Divers": 5000}
    assert client.post("/api/budgets", json={"budgets": {"Inexistante": 100}}).status_code == 400
    assert client.post("/api/budgets", json={"budgets": {"❓ Divers": -5}}).status_code == 400
    client.post("/api/auth/logout")
    assert client.post("/api/budgets", json={"budgets": {"❓ Divers": 100}}).status_code == 401


def test_budget_pace():
    from datetime import date

    from services.budget_service import pace

    assert pace(30000, 31000, date(2026, 12, 8), "2026-12")["state"] == "over_budget"
    assert pace(31000, 20000, date(2026, 12, 8), "2026-12")["state"] == "ahead_of_pace"  # attendu 80 €
    assert pace(31000, 8000, date(2026, 12, 8), "2026-12")["state"] == "on_track"
    assert pace(31000, 8000, date(2026, 12, 8), "2026-11")["expected_by_today_cents"] == 31000
