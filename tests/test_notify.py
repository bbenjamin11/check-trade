"""Notifications push : chiffrement (vecteur officiel RFC 8291), VAPID, abonnement, règles, envoi unique.
Aucun appel réseau : l'envoi est remplacé par un faux qui note les messages."""

import json
import os
from datetime import date, datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from notify import checks, push, webpush

b64d, b64e = webpush.b64url_decode, webpush.b64url_encode

# RFC 8291, annexe A
RFC_SENDER_PRIVATE = "yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw"
RFC_UA_PUBLIC = "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4"
RFC_AUTH = "BTBZMqHH6r4Tts7J_aSIgg"
RFC_SALT = "DGv6ra1nlYgDCS1FRnbzlw"
RFC_BODY = (
    "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8w"
    "EqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN"
)


def fake_subscription(n=1) -> dict:
    key = ec.generate_private_key(ec.SECP256R1())
    return {"endpoint": f"https://fcm.googleapis.com/fcm/send/test-{n}",
            "keys": {"p256dh": b64e(webpush._public_bytes(key.public_key())), "auth": b64e(os.urandom(16))}}


class Recorder:
    def __init__(self, status=201):
        self.status, self.sent = status, []

    def __call__(self, vapid, subscription, message, topic=None):
        self.sent.append(message)
        return webpush.SendResult(self.status)


@pytest.fixture
def vapid_env(monkeypatch):
    monkeypatch.setenv("VAPID_PRIVATE_KEY", webpush.generate_private_key_b64())
    monkeypatch.setenv("VAPID_SUBJECT", "https://example.org")


@pytest.fixture
def rec(monkeypatch):
    r = Recorder()
    monkeypatch.setattr(webpush, "send", r)
    monkeypatch.setattr(push.send_all, "__kwdefaults__", {"vapid": None, "sender": r})
    return r


def test_encryption_matches_rfc8291_example():
    body = webpush.encrypt(b"When I grow up, I want to be a watermelon", b64d(RFC_UA_PUBLIC), b64d(RFC_AUTH),
                           sender_key=webpush.private_key_from_b64(RFC_SENDER_PRIVATE), salt=b64d(RFC_SALT))
    assert b64e(body) == RFC_BODY


def test_vapid_header_is_a_valid_es256_jwt():
    vapid = webpush.Vapid(webpush.private_key_from_b64(webpush.generate_private_key_b64()), "https://example.org")
    token, key = vapid.authorization("https://fcm.googleapis.com/fcm/send/abc", now=1_000_000) \
        .removeprefix("vapid t=").split(", k=")
    head, claims, signature = token.split(".")
    assert json.loads(b64d(claims))["aud"] == "https://fcm.googleapis.com"
    raw = b64d(signature)
    der = encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))
    ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b64d(key)).verify(
        der, f"{head}.{claims}".encode(), ec.ECDSA(hashes.SHA256()))


def test_subscription_validation():
    good = fake_subscription()
    assert push.valid_subscription(good)
    for endpoint in ("https://evil.example.org/x", "https://fcm.googleapis.com.evil.org/x",
                     "http://fcm.googleapis.com/x", "https://127.0.0.1/x"):
        assert push.valid_subscription({**good, "endpoint": endpoint}) is None
    assert push.valid_subscription({**good, "keys": {"p256dh": "AAAA", "auth": good["keys"]["auth"]}}) is None


def test_api_subscribe_prefs_test(logged_client, repo, vapid_env, rec):
    st = logged_client.get("/api/push").get_json()
    assert st["configured"] and st["public_key"] and st["devices"] == [] and st["prefs"]["budget"] is True
    assert logged_client.post("/api/push/subscribe", json={"subscription": {"endpoint": "https://evil.org/x"}}).status_code == 400
    sub = fake_subscription()
    assert logged_client.post("/api/push/subscribe", json={"subscription": sub, "device": "Android · Chrome"}).status_code == 200
    assert logged_client.get("/api/push").get_json()["devices"][0]["device"] == "Android · Chrome"
    r = logged_client.post("/api/push/test")
    assert r.status_code == 200 and rec.sent[-1]["title"] == "Test Check Trade"
    assert logged_client.post("/api/push/prefs", json={"prefs": {"todo": False, "inconnu": True}}).get_json()["prefs"]["todo"] is False
    assert logged_client.post("/api/push/unsubscribe", json={"endpoint": sub["endpoint"]}).get_json()["ok"]


def test_push_requires_login(client):
    assert client.get("/api/push").status_code == 401
    assert client.post("/api/push/subscribe", json={}).status_code == 401


def _spend(repo, day: str, desc: str, cents: int):
    repo.import_records("belfius", [{"date": day, "amount_cents": -cents, "description": desc}], source="test")


def test_rules_send_once_and_dead_devices_removed(repo, vapid_env, rec):
    from services import budget_service, categorize_service

    conn = repo.conn
    today = date(2026, 12, 8)
    push.subscribe(conn, push.valid_subscription(fake_subscription(1)))
    assert checks.run_all(conn, today) == 0  # rien à dire

    for i in range(10):
        _spend(repo, f"2026-12-0{1 + i % 7}", f"Boutique inconnue {i}", 1000)
    categorize_service.refresh(repo)
    budget_service.update(repo, {"❓ Divers": 5000})
    repo.set_kv("tr.last_sync", {"last_sync_at": (datetime(2026, 11, 28, tzinfo=timezone.utc)).isoformat()})

    assert checks.run_all(conn, today) == 3  # budget dépassé, synchro (10 j), 10 à classer
    titles = [m["title"] for m in rec.sent]
    assert "Budget dépassé : ❓ Divers" in titles and "Synchro Trade Republic à faire" in titles
    assert "10 dépenses à classer" in titles
    assert all("€" not in m["title"] + m["body"] for m in rec.sent)  # pas de montant
    assert checks.run_all(conn, today) == 0  # déjà envoyées
    assert checks.run_all(conn, today + timedelta(days=3)) == 1  # rappel de synchro 3 j plus tard

    # bilan mensuel le 1er, une fois
    assert checks.check_monthly(conn, date(2027, 1, 1)) and not checks.check_monthly(conn, date(2027, 1, 2))

    # type coupé : rien
    push.set_prefs(conn, {"sync": False})
    assert checks.check_sync(conn, today + timedelta(days=9)) is False

    # appareil disparu (410) : retiré
    rec.status = 410
    push.send_all(conn, {"title": "x"})
    assert push.devices(conn) == []


def test_nothing_without_keys(repo, monkeypatch):
    monkeypatch.delenv("VAPID_PRIVATE_KEY", raising=False)
    push.subscribe(repo.conn, push.valid_subscription(fake_subscription()))
    assert checks.run_all(repo.conn, date(2026, 12, 8)) == 0
    assert push.notify_once(repo.conn, "todo", "k", "t") is False
    assert repo.conn.execute("SELECT COUNT(*) FROM notifications_log").fetchone()[0] == 0


def test_startup_announces_new_version(repo, vapid_env, rec, monkeypatch):
    push.subscribe(repo.conn, push.valid_subscription(fake_subscription()))
    monkeypatch.setenv("APP_VERSION", "aaa111")
    assert checks.announce_startup(repo.conn) is False  # premier démarrage : rien
    monkeypatch.setenv("APP_VERSION", "bbb222")
    monkeypatch.setenv("APP_VERSION_SUBJECT", "Budgets mensuels")
    assert checks.announce_startup(repo.conn) is True
    assert rec.sent[-1] == {"title": "Nouvelle version de Check Trade", "body": "Budgets mensuels", "url": "/", "tag": "server"}
