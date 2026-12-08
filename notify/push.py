"""Abonnements push (appareils) et envoi des notifications.

Une notification a un type (`kind`, réglable dans l'appli) et une clé : `notify_once` ne l'envoie
qu'une fois par (type, clé) grâce à `notifications_log`. Le texte ne contient pas de montant
(il s'affiche sur l'écran verrouillé).
"""
from __future__ import annotations

import logging
import threading
from urllib.parse import urlsplit

from db.repository import Repository

from . import webpush

logger = logging.getLogger(__name__)

PREFS_KEY = "notify.prefs"
MAX_DEVICES = 5
MAX_FAILURES = 5  # échecs réseau d'affilée avant de retirer un appareil

KINDS = {
    "budget": "Budget atteint (80 %) ou dépassé",
    "sync": "Synchro Trade Republic à faire (plus de 7 jours)",
    "todo": "Dépenses à classer (10 ou plus)",
    "monthly": "Bilan du mois écoulé (le 1er)",
    "security": "Connexions ratées sur mon compte",
    "server": "Nouvelle version en ligne / serveur redémarré",
}

# Services de push des navigateurs. Le serveur envoie une requête à l'adresse fournie par le
# navigateur : n'accepter que ces hôtes empêche de s'en servir pour viser n'importe quel site.
PUSH_HOSTS = (
    "fcm.googleapis.com",  # Chrome, Edge, Samsung Internet, Opera
    "push.services.mozilla.com",  # Firefox
    "push.apple.com",  # Safari
    "notify.windows.com",  # Windows
)


def endpoint_allowed(endpoint: str) -> bool:
    parts = urlsplit(endpoint)
    host = (parts.hostname or "").lower()
    return parts.scheme == "https" and any(host == h or host.endswith("." + h) for h in PUSH_HOSTS)


def valid_subscription(data: object) -> dict | None:
    """Abonnement envoyé par le navigateur (`PushSubscription.toJSON()`), vérifié ; None s'il est invalide."""
    if not isinstance(data, dict):
        return None
    endpoint, keys = data.get("endpoint"), data.get("keys")
    if not isinstance(endpoint, str) or len(endpoint) > 1000 or not endpoint_allowed(endpoint):
        return None
    if not isinstance(keys, dict):
        return None
    p256dh, auth = keys.get("p256dh"), keys.get("auth")
    if not isinstance(p256dh, str) or not isinstance(auth, str) or len(p256dh) > 200 or len(auth) > 50:
        return None
    try:
        public, secret = webpush.b64url_decode(p256dh), webpush.b64url_decode(auth)
    except ValueError:
        return None
    if len(public) != 65 or public[0] != 4 or len(secret) != 16:
        return None
    return {"endpoint": endpoint, "p256dh": p256dh, "auth": auth}


def subscribe(conn, sub: dict, device: str = "") -> None:
    with conn:
        conn.execute(
            """INSERT INTO push_subscriptions (endpoint, p256dh, auth, device) VALUES (?, ?, ?, ?)
               ON CONFLICT (endpoint) DO UPDATE SET p256dh = excluded.p256dh, auth = excluded.auth,
               device = excluded.device, failures = 0""",
            (sub["endpoint"], sub["p256dh"], sub["auth"], device[:80]))
        conn.execute("DELETE FROM push_subscriptions WHERE id NOT IN "
                     "(SELECT id FROM push_subscriptions ORDER BY id DESC LIMIT ?)", (MAX_DEVICES,))


def unsubscribe(conn, endpoint: str) -> bool:
    with conn:
        return conn.execute("DELETE FROM push_subscriptions WHERE endpoint = ?", (endpoint,)).rowcount > 0


def devices(conn) -> list[dict]:
    return [dict(r) for r in conn.execute(
        "SELECT id, device, created_at, last_ok_at FROM push_subscriptions ORDER BY id")]


def prefs(conn) -> dict[str, bool]:
    saved = Repository(conn).get_kv(PREFS_KEY) or {}
    return {k: bool(saved.get(k, True)) for k in KINDS}


def set_prefs(conn, changes: dict) -> dict[str, bool]:
    current = prefs(conn)
    for k, v in changes.items():
        if k in KINDS and isinstance(v, bool):
            current[k] = v
    Repository(conn).set_kv(PREFS_KEY, current)
    return current


def send_all(conn, message: dict, *, vapid: webpush.Vapid | None = None, sender=webpush.send) -> int:
    """Envoie à tous les appareils. Retire ceux qui n'existent plus. Renvoie le nombre d'envois réussis."""
    vapid = vapid or webpush.Vapid.from_env()
    if vapid is None:
        return 0
    ok = 0
    for row in conn.execute("SELECT * FROM push_subscriptions").fetchall():
        res = sender(vapid, dict(row), message, topic=message.get("tag"))
        with conn:
            if res.ok:
                ok += 1
                conn.execute("UPDATE push_subscriptions SET last_ok_at = datetime('now'), failures = 0 WHERE id = ?",
                             (row["id"],))
            elif res.gone or row["failures"] + 1 >= MAX_FAILURES:
                conn.execute("DELETE FROM push_subscriptions WHERE id = ?", (row["id"],))
                logger.info("push : appareil %d retiré (statut %d)", row["id"], res.status)
            else:
                conn.execute("UPDATE push_subscriptions SET failures = failures + 1 WHERE id = ?", (row["id"],))
    return ok


def ready(conn) -> bool:
    return webpush.Vapid.from_env() is not None and bool(
        conn.execute("SELECT 1 FROM push_subscriptions LIMIT 1").fetchone())


def notify_once(conn, kind: str, key: str, title: str, body: str = "", url: str = "/", **kw) -> bool:
    """Envoie (type, clé) une seule fois. Rien n'est noté si le type est coupé ou s'il n'y a aucun
    appareil : l'alerte partira quand ce sera possible. Renvoie True si elle a été envoyée."""
    if not prefs(conn).get(kind) or not ready(conn):
        return False
    with conn:
        cur = conn.execute("INSERT OR IGNORE INTO notifications_log (kind, key, title) VALUES (?, ?, ?)",
                           (kind, key, title))
    if not cur.rowcount:
        return False
    n = send_all(conn, {"title": title, "body": body, "url": url, "tag": kind}, **kw)
    with conn:
        conn.execute("UPDATE notifications_log SET sent = ? WHERE kind = ? AND key = ?", (n, kind, key))
    logger.info("push %s/%s : %d appareil(s)", kind, key, n)
    return n > 0


def notify_in_background(kind: str, key: str, title: str, body: str = "", url: str = "/") -> None:
    """Depuis une requête web : envoi dans un fil à part (sa propre connexion), sans faire attendre."""
    def run():
        from db.connection import connect

        conn = connect()
        try:
            notify_once(conn, kind, key, title, body, url)
        except Exception:  # noqa: BLE001 - une notification ratée ne doit rien casser
            logger.exception("notification %s impossible", kind)
        finally:
            conn.close()

    threading.Thread(target=run, daemon=True).start()


def recent(conn, limit: int = 10) -> list[dict]:
    return [dict(r) for r in conn.execute(
        "SELECT kind, title, created_at, sent FROM notifications_log ORDER BY id DESC LIMIT ?", (limit,))]
