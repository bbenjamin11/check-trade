from services.tr_sync_service import describe_tr_error


class _Resp:
    def __init__(self, status, body):
        self.status_code, self._body = status, body

    def json(self):
        if isinstance(self._body, Exception):
            raise self._body
        return self._body


class _HTTPError(Exception):
    def __init__(self, resp):
        super().__init__("boom +33612345678")
        self.response = resp


def test_rate_limit_with_wait():
    e = _HTTPError(_Resp(429, {"errors": [{"errorCode": "TOO_MANY_REQUESTS",
                                           "meta": {"nextAttemptInSeconds": 120}}]}))
    msg = describe_tr_error(e)
    assert "HTTP 429" in msg and "120" in msg


def test_unauthorized_without_body_and_no_leak():
    msg = describe_tr_error(_HTTPError(_Resp(401, ValueError("not json"))))
    assert "HTTP 401" in msg and "+336" not in msg


def test_waf_value_error():
    assert "WAF" in describe_tr_error(ValueError("blocked ... AWS WAF token is missing"))


def test_other_exception():
    assert describe_tr_error(RuntimeError("x")) == "RuntimeError"


# ---- flux de connexion v2 (confirmation dans l'app TR), sans réseau

class _FakeApi:
    """Imite TradeRepublicApi v2 : confirmation dans l'app, pas de code."""
    weblogin_needs_authenticator = False

    def __init__(self, status="PENDING"):
        self.status = status
        self.completed_with = "unset"

    def _get_weblogin_process(self, quiet=False):
        return {"status": self.status}

    def complete_weblogin(self, verify_code=None):
        self.completed_with = verify_code


def test_status_and_verify_without_code(logged_client, repo, monkeypatch):
    from services.tr_session_store import TRSessionStore
    from services.tr_sync_service import SyncResult, TRSyncService

    api = _FakeApi()
    sid = TRSessionStore().create(api=api, user_id="owner")

    r = logged_client.post("/api/tr/sync/status", json={"session_id": sid})
    assert r.get_json()["status"] == "PENDING"
    api.status = "CONFIRMED"
    assert logged_client.post("/api/tr/sync/status", json={"session_id": sid}).get_json()["status"] == "CONFIRMED"

    def fake_fetch(self, api_, not_before_iso=None):
        evt = {"timestamp": "2026-12-01T10:00:00", "amount": {"value": -12.5},
               "title": "Lidl", "subtitle": "", "eventType": "CARD_TRANSACTION", "id": "e1"}
        return [evt], 0, "2026-12-01T10:00:00", "100.0", "EUR"

    async def fake_async(self, api_, not_before_iso=None):
        return fake_fetch(self, api_, not_before_iso)

    monkeypatch.setattr(TRSyncService, "_fetch_data_async", fake_async)
    r = logged_client.post("/api/tr/sync/verify", json={"session_id": sid, "code": ""})
    assert r.status_code == 200, r.get_json()
    assert r.get_json()["added"] == 1 and api.completed_with is None
    assert repo.count() == 1 and repo.last_tr_sync() == "2026-12-01T10:00:00"
    # session détruite après usage
    assert logged_client.post("/api/tr/sync/status", json={"session_id": sid}).status_code == 410


def test_verify_requires_code_when_authenticator(logged_client):
    from services.tr_session_store import TRSessionStore

    api = _FakeApi()
    api.weblogin_needs_authenticator = True
    sid = TRSessionStore().create(api=api, user_id="owner")
    r = logged_client.post("/api/tr/sync/verify", json={"session_id": sid, "code": ""})
    assert r.status_code == 502 and "authentification" in r.get_json()["error"]
