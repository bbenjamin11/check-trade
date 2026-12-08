"""Protocole Web Push : chiffrement du message (RFC 8291, « aes128gcm ») et signature VAPID
(RFC 8292). Écrit ici avec la seule bibliothèque `cryptography` plutôt qu'avec pywebpush, qui
tire aiohttp et une dizaine de paquets pour quatre fonctions (le VPS est compté en Mo).
Vérifié contre l'exemple complet de la RFC 8291 (annexe A, tests/test_push.py).

Clés VAPID : une paire P-256 propre au site, générée une fois au déploiement (deploy.yml).
La clé privée reste dans le `.env` (VAPID_PRIVATE_KEY) ; la clé publique en est déduite et
donnée au navigateur lors de l'abonnement. La changer invalide tous les abonnements existants.
"""
from __future__ import annotations

import base64
import json
import os
import struct
import time
from dataclasses import dataclass
from urllib.parse import urlsplit

import requests
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

RECORD_SIZE = 4096
# Un service de push accepte au moins 4096 octets chiffrés : en-tête (86) + étiquette (16) +
# délimiteur (1) laissent ~3990 octets de JSON. On reste très en dessous.
MAX_PAYLOAD = 3000
TIMEOUT = 10  # secondes par envoi


def b64url_decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _public_bytes(key: ec.EllipticCurvePublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def _hkdf(salt: bytes, ikm: bytes, info: bytes, length: int) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)


def encrypt(
    plaintext: bytes,
    ua_public: bytes,
    auth_secret: bytes,
    *,
    sender_key: ec.EllipticCurvePrivateKey | None = None,
    salt: bytes | None = None,
) -> bytes:
    """Corps chiffré d'un message push (RFC 8291 §3-4, un seul enregistrement).
    `sender_key` et `salt` ne sont fournis que par les tests (vecteur de la RFC) :
    en usage normal ils sont tirés au hasard à chaque message."""
    sender_key = sender_key or ec.generate_private_key(ec.SECP256R1())
    salt = salt or os.urandom(16)
    ua_key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), ua_public)
    as_public = _public_bytes(sender_key.public_key())

    shared = sender_key.exchange(ec.ECDH(), ua_key)
    ikm = _hkdf(auth_secret, shared, b"WebPush: info\x00" + ua_public + as_public, 32)
    cek = _hkdf(salt, ikm, b"Content-Encoding: aes128gcm\x00", 16)
    nonce = _hkdf(salt, ikm, b"Content-Encoding: nonce\x00", 12)

    ciphertext = AESGCM(cek).encrypt(nonce, plaintext + b"\x02", None)  # 0x02 = dernier enregistrement
    header = salt + struct.pack(">IB", RECORD_SIZE, len(as_public)) + as_public
    return header + ciphertext


@dataclass(frozen=True)
class Vapid:
    private_key: ec.EllipticCurvePrivateKey
    subject: str  # « mailto:… » ou « https://… » : le contact donné aux services de push

    @classmethod
    def from_env(cls) -> "Vapid | None":
        """Clés lues dans l'environnement ; None si les notifications ne sont pas configurées."""
        raw, subject = os.environ.get("VAPID_PRIVATE_KEY", ""), os.environ.get("VAPID_SUBJECT", "")
        if not raw or not subject:
            return None
        return cls(private_key_from_b64(raw), subject)

    @property
    def public_key_b64(self) -> str:
        """Clé publique au format attendu par `pushManager.subscribe({applicationServerKey})`."""
        return b64url_encode(_public_bytes(self.private_key.public_key()))

    def authorization(self, endpoint: str, now: float | None = None) -> str:
        """En-tête Authorization (RFC 8292) : un JWT ES256 signé pour l'origine du service de push."""
        parts = urlsplit(endpoint)
        claims = {
            "aud": f"{parts.scheme}://{parts.netloc}",
            "exp": int((now or time.time()) + 12 * 3600),
            "sub": self.subject,
        }
        signing_input = (
            b64url_encode(json.dumps({"typ": "JWT", "alg": "ES256"}, separators=(",", ":")).encode())
            + "."
            + b64url_encode(json.dumps(claims, separators=(",", ":")).encode())
        )
        r, s = decode_dss_signature(self.private_key.sign(signing_input.encode(), ec.ECDSA(hashes.SHA256())))
        jwt = signing_input + "." + b64url_encode(r.to_bytes(32, "big") + s.to_bytes(32, "big"))
        return f"vapid t={jwt}, k={self.public_key_b64}"


def private_key_from_b64(raw: str) -> ec.EllipticCurvePrivateKey:
    return ec.derive_private_key(int.from_bytes(b64url_decode(raw), "big"), ec.SECP256R1())


def generate_private_key_b64() -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    return b64url_encode(key.private_numbers().private_value.to_bytes(32, "big"))


@dataclass(frozen=True)
class SendResult:
    status: int  # code HTTP du service de push (0 = erreur réseau)

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300

    @property
    def gone(self) -> bool:
        """Abonnement expiré ou retiré par l'utilisateur : à supprimer de la base."""
        return self.status in (404, 410)


def send(
    vapid: Vapid,
    subscription: dict,
    payload: dict,
    *,
    ttl: int = 24 * 3600,
    topic: str | None = None,
    session: requests.Session | None = None,
) -> SendResult:
    """Envoie un message à un abonnement {endpoint, p256dh, auth}. Ne lève jamais d'exception
    réseau : le résultat dit si l'envoi a réussi ou si l'abonnement est mort.
    `topic` : un message plus récent du même sujet remplace celui pas encore livré."""
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode()
    if len(body) > MAX_PAYLOAD:
        raise ValueError(f"message push trop long ({len(body)} octets)")
    encrypted = encrypt(body, b64url_decode(subscription["p256dh"]), b64url_decode(subscription["auth"]))
    headers = {
        "Authorization": vapid.authorization(subscription["endpoint"]),
        "Content-Encoding": "aes128gcm",
        "Content-Type": "application/octet-stream",
        "TTL": str(ttl),
        "Urgency": "normal",
    }
    if topic:
        headers["Topic"] = topic[:32]
    try:
        response = (session or requests).post(subscription["endpoint"], data=encrypted, headers=headers, timeout=TIMEOUT)
    except requests.RequestException:
        return SendResult(0)
    return SendResult(response.status_code)
