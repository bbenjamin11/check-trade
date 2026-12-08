#!/usr/bin/env python3
"""
Authentification : un seul compte (moi), identifiant + mot de passe.

- Le mot de passe est stocké HACHÉ (scrypt, bibliothèque standard) dans la table kv
  (`auth.username`, `auth.password_hash`). Il se définit sur le serveur avec
  `scripts/set_password.py` — jamais depuis le site.
- Session : cookie Flask signé (FLASK_SECRET_KEY), 30 jours. Changer le mot de passe
  déconnecte toutes les sessions (empreinte du hash dans le cookie).
- Anti force brute par IP, en mémoire : délai minimal entre essais, blocage après
  MAX_ATTEMPTS échecs. Chaque échec est journalisé `AUTH_FAIL ip=…` (pour fail2ban).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import secrets
import threading
import time

from flask import request, session

logger = logging.getLogger(__name__)

MAX_ATTEMPTS = 5
LOCKOUT_SECONDS = 15 * 60
MIN_DELAY_BETWEEN_ATTEMPTS = 1.5

# scrypt : n=2^14, r=8, p=1 -> ~16 Mo de mémoire par vérification (VPS à 850 Mo).
_SCRYPT_N, _SCRYPT_R, _SCRYPT_P = 2 ** 14, 8, 1

KV_USERNAME = "auth.username"
KV_PASSWORD_HASH = "auth.password_hash"


# ---------------------------------------------------------------- hachage

def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt,
                            n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P, maxmem=64 * 1024 * 1024)
    b64 = lambda b: base64.urlsafe_b64encode(b).decode("ascii")  # noqa: E731
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${b64(salt)}${b64(digest)}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, n, r, p, salt, digest = stored.split("$")
        if algo != "scrypt":
            return False
        expected = base64.urlsafe_b64decode(digest)
        got = hashlib.scrypt(password.encode("utf-8"), salt=base64.urlsafe_b64decode(salt),
                             n=int(n), r=int(r), p=int(p), maxmem=64 * 1024 * 1024,
                             dklen=len(expected))
        return hmac.compare_digest(got, expected)
    except (ValueError, TypeError):
        return False


def _fingerprint(stored_hash: str) -> str:
    return hashlib.sha256(stored_hash.encode()).hexdigest()[:16]


# ---------------------------------------------------------------- service

class AuthService:
    """Singleton : l'état anti force brute est partagé par les threads du worker."""

    _instance: "AuthService | None" = None
    _lock = threading.Lock()

    def __new__(cls) -> "AuthService":
        with cls._lock:
            if cls._instance is None:
                cls._instance = super().__new__(cls)
                cls._instance._attempts = {}
        return cls._instance

    # ---- IP / anti force brute

    @staticmethod
    def client_ip() -> str:
        # nginx pose X-Real-IP ; X-Forwarded-For en secours (premier élément).
        return (request.headers.get("X-Real-IP")
                or request.headers.get("X-Forwarded-For", request.remote_addr or "unknown")
                ).split(",")[0].strip()

    def is_locked(self, ip: str) -> tuple[bool, int]:
        st = self._attempts.get(ip)
        if st and st.get("locked_until", 0) > time.time():
            return True, int(st["locked_until"] - time.time()) + 1
        return False, 0

    def too_fast(self, ip: str) -> bool:
        st = self._attempts.get(ip)
        return bool(st and time.time() - st.get("last", 0) < MIN_DELAY_BETWEEN_ATTEMPTS)

    def record_failure(self, ip: str) -> int:
        """Retourne le nombre d'essais restants (0 = bloqué)."""
        with self._lock:
            st = self._attempts.setdefault(ip, {"count": 0})
            st["count"] += 1
            st["last"] = time.time()
            remaining = max(0, MAX_ATTEMPTS - st["count"])
            if remaining == 0:
                st["locked_until"] = time.time() + LOCKOUT_SECONDS
                st["count"] = 0
        logger.warning("AUTH_FAIL ip=%s remaining=%d", ip, remaining)
        if remaining in (MAX_ATTEMPTS - 3, 0):
            _alert_failed_logins(ip, remaining)
        return remaining

    def record_success(self, ip: str) -> None:
        self._attempts.pop(ip, None)

    # ---- identifiants (base)

    @staticmethod
    def credentials(repo) -> tuple[str | None, str | None]:
        return repo.get_kv(KV_USERNAME), repo.get_kv(KV_PASSWORD_HASH)

    @staticmethod
    def set_credentials(repo, username: str, password: str) -> None:
        repo.set_kv(KV_USERNAME, username.strip())
        repo.set_kv(KV_PASSWORD_HASH, hash_password(password))

    def check(self, repo, username: str, password: str) -> bool:
        user, stored = self.credentials(repo)
        if not user or not stored:
            return False
        ok_pwd = verify_password(password, stored)  # toujours calculé (temps constant)
        return ok_pwd and hmac.compare_digest(username.strip().lower(), user.lower())

    # ---- session

    def open_session(self, repo) -> None:
        _, stored = self.credentials(repo)
        session.clear()
        session.permanent = True
        session["auth"] = _fingerprint(stored or "")

    def is_authenticated(self, repo) -> bool:
        token = session.get("auth")
        if not token:
            return False
        _, stored = self.credentials(repo)
        return bool(stored) and hmac.compare_digest(token, _fingerprint(stored))

    @staticmethod
    def close_session() -> None:
        session.clear()


def _alert_failed_logins(ip: str, remaining: int) -> None:
    """Notification push « connexions ratées » (3e échec, puis blocage), une fois par adresse et par heure."""
    from notify import push, webpush

    if webpush.Vapid.from_env() is None:
        return
    hour = time.strftime("%Y-%m-%dT%H", time.gmtime())
    title = "Accès bloqué 15 min après 5 mots de passe faux" if remaining == 0 else "3 mots de passe faux sur Check Trade"
    push.notify_in_background("security", f"{ip}:{hour}:{remaining}", title,
                              f"Depuis l'adresse {ip}. Si ce n'est pas toi, rien n'est ouvert, mais garde un œil.", "/")
