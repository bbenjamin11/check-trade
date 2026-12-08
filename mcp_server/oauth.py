"""Serveur d'autorisation OAuth 2.1 du connecteur, sur le compte unique du site (aucun service externe).

Repris de Neuf Mètres (handball-dashboard/mcp_server/oauth.py), réduit à un seul utilisateur.

Ce que demande la spécification MCP « Authorization » (et ce que Claude utilise) :
- métadonnées de découverte (RFC 9728 pour /mcp, RFC 8414 pour ce serveur) : routes.py ;
- enregistrement dynamique des clients (RFC 7591) : `register_client` ;
- code d'autorisation + PKCE S256 OBLIGATOIRE (pas de « plain », pas de flux implicite) ;
- jetons d'accès courts (ACCESS_TTL), jetons de renouvellement remplacés à chaque usage (REFRESH_TTL).

Sécurité :
- tout secret (code, jeton, secret de client) = 256 bits aléatoires, stocké en SHA-256 seulement ;
- adresse de retour comparée EXACTEMENT à celle enregistrée ; https, ou boucle locale en http ;
- code à usage unique, 5 minutes ; présenté une 2e fois → la connexion entière est révoquée ;
- jeton de renouvellement déjà remplacé présenté à nouveau → vol probable → connexion révoquée.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

CODE_TTL = timedelta(minutes=5)
ACCESS_TTL = timedelta(hours=1)
REFRESH_TTL = timedelta(days=30)
UNUSED_CLIENT_TTL = timedelta(days=1)
MAX_REDIRECT_URIS = 5
REDIRECT_URI_MAX = 500
CLIENT_NAME_MAX = 60
SCOPE = "mcp"
AUTH_METHODS = ("none", "client_secret_post", "client_secret_basic")
LOOPBACK_HOSTS = ("localhost", "127.0.0.1", "::1")
TIME_FORMAT = "%Y-%m-%d %H:%M:%S"
_VERIFIER_RE = re.compile(r"^[A-Za-z0-9._~-]{43,128}$")
_CHALLENGE_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)


def fmt(moment: datetime) -> str:
    return moment.strftime(TIME_FORMAT)


def secret_hash(secret: str) -> str:
    """Empreinte d'un secret aléatoire de 256 bits : SHA-256 suffit (rien à deviner)."""
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


class OAuthError(Exception):
    """Erreur renvoyée au client : `error` (code normalisé) et `description` (anglais)."""

    def __init__(self, error: str, description: str, status: int = 400):
        super().__init__(description)
        self.error, self.description, self.status = error, description, status

    def body(self) -> dict:
        return {"error": self.error, "error_description": self.description}


def _new_secret() -> str:
    return secrets.token_urlsafe(32)


# ------------------------------------------------------------------ clients

def valid_redirect_uri(uri) -> bool:
    if not isinstance(uri, str) or not uri or len(uri) > REDIRECT_URI_MAX or not uri.isprintable():
        return False
    try:
        parts = urlsplit(uri)
        host = parts.hostname
        parts.port  # noqa: B018 - lève ValueError si le port est invalide
    except ValueError:
        return False
    if not host or parts.username or parts.password or parts.fragment or "\\" in uri:
        return False
    if parts.scheme == "https":
        return True
    return parts.scheme == "http" and host in LOOPBACK_HOSTS


def register_client(conn, metadata, now: datetime | None = None) -> dict:
    """Enregistre un client (RFC 7591) ; renvoie la réponse (avec son secret, montré une fois)."""
    if not isinstance(metadata, dict):
        raise OAuthError("invalid_client_metadata", "metadata must be a JSON object")
    uris = metadata.get("redirect_uris")
    if not isinstance(uris, list) or not uris or len(uris) > MAX_REDIRECT_URIS:
        raise OAuthError("invalid_redirect_uri", f"1 to {MAX_REDIRECT_URIS} redirect_uris required")
    if not all(valid_redirect_uri(u) for u in uris):
        raise OAuthError("invalid_redirect_uri", "redirect_uris must be https URLs (or http on localhost)")
    method = metadata.get("token_endpoint_auth_method") or "client_secret_basic"
    if method not in AUTH_METHODS:
        raise OAuthError("invalid_client_metadata", "unsupported token_endpoint_auth_method")
    grant_types = metadata.get("grant_types") or ["authorization_code"]
    if not isinstance(grant_types, list) or not set(grant_types) <= {"authorization_code", "refresh_token"}:
        raise OAuthError("invalid_client_metadata", "only authorization_code and refresh_token grants are supported")
    if (metadata.get("response_types") or ["code"]) != ["code"]:
        raise OAuthError("invalid_client_metadata", "only the code response type is supported")
    name = metadata.get("client_name")
    name = " ".join(name.split())[:CLIENT_NAME_MAX] if isinstance(name, str) else ""
    name = name if name and name.isprintable() else "Client MCP"

    now = now or utcnow()
    client_id = _new_secret()
    client_secret = _new_secret() if method != "none" else None
    with conn:
        # Ménage : clients jamais autorisés (enregistrement abandonné, robot…).
        conn.execute(
            """DELETE FROM mcp_clients WHERE created_at < ?
               AND NOT EXISTS (SELECT 1 FROM mcp_grants gr WHERE gr.client_id = mcp_clients.id)""",
            (fmt(now - UNUSED_CLIENT_TTL),),
        )
        conn.execute(
            """INSERT INTO mcp_clients (client_id, secret_hash, auth_method, name, redirect_uris, created_at)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (client_id, secret_hash(client_secret) if client_secret else None, method, name,
             json.dumps(uris), fmt(now)),
        )
    response = {
        "client_id": client_id,
        "client_id_issued_at": int(now.replace(tzinfo=timezone.utc).timestamp()),
        "client_name": name,
        "redirect_uris": uris,
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": method,
        "scope": SCOPE,
    }
    if client_secret:
        response["client_secret"] = client_secret
        response["client_secret_expires_at"] = 0
    return response


def get_client(conn, client_id) -> dict | None:
    if not isinstance(client_id, str) or not client_id or len(client_id) > 100:
        return None
    row = conn.execute("SELECT * FROM mcp_clients WHERE client_id = ?", (client_id,)).fetchone()
    if row is None:
        return None
    client = dict(row)
    client["redirect_uris"] = json.loads(client["redirect_uris"])
    return client


def authenticate_client(conn, client_id, client_secret, method_used: str) -> dict:
    client = get_client(conn, client_id)
    if client is None:
        raise OAuthError("invalid_client", "unknown client", 401)
    if client["secret_hash"] is None:
        if client_secret:
            raise OAuthError("invalid_client", "this client has no secret", 401)
        return client
    if method_used == "none" or not client_secret or not hmac.compare_digest(
        client["secret_hash"], secret_hash(client_secret)
    ):
        raise OAuthError("invalid_client", "client authentication failed", 401)
    return client


# ------------------------------------------------------------------ autorisation

def check_authorize_request(conn, args) -> tuple[dict, dict]:
    """Paramètres de /oauth/authorize → (client, demande propre).

    Client inconnu ou adresse de retour non enregistrée → OAuthError status 400 : affichée, PAS de
    redirection (sinon redirection ouverte). Le reste → status 302 : renvoyée au client."""
    client = get_client(conn, args.get("client_id"))
    if client is None:
        raise OAuthError("invalid_client", "unknown client")
    redirect_uri = args.get("redirect_uri")
    if redirect_uri is None and len(client["redirect_uris"]) == 1:
        redirect_uri = client["redirect_uris"][0]
    if redirect_uri not in client["redirect_uris"]:
        raise OAuthError("invalid_request", "redirect_uri does not match the registered ones")
    request = {"client_id": client["client_id"], "redirect_uri": redirect_uri, "state": args.get("state") or ""}
    if len(request["state"]) > 500:
        raise OAuthError("invalid_request", "state too long", 302)
    if args.get("response_type") != "code":
        raise OAuthError("unsupported_response_type", "only response_type=code is supported", 302)
    challenge = args.get("code_challenge") or ""
    if args.get("code_challenge_method") != "S256" or not _CHALLENGE_RE.match(challenge):
        raise OAuthError("invalid_request", "PKCE with code_challenge_method=S256 is required", 302)
    request["code_challenge"] = challenge
    return client, request


def revoke_grant_tx(conn, grant_id: int, reason: str, now: datetime) -> bool:
    """Révoque une connexion et ses jetons (dans la transaction en cours). True si elle était active."""
    cur = conn.execute(
        "UPDATE mcp_grants SET revoked_at = ?, revoked_reason = ? WHERE id = ? AND revoked_at IS NULL",
        (fmt(now), reason, grant_id),
    )
    conn.execute("UPDATE mcp_tokens SET revoked_at = ? WHERE grant_id = ? AND revoked_at IS NULL", (fmt(now), grant_id))
    conn.execute("DELETE FROM mcp_auth_codes WHERE grant_id = ? AND used_at IS NULL", (grant_id,))
    return cur.rowcount > 0


def approve(conn, client: dict, request: dict, now: datetime | None = None) -> str:
    """« Autoriser » cliqué : nouvelle connexion (la précédente avec ce client est remplacée) + code."""
    now = now or utcnow()
    code = _new_secret()
    with conn:
        for old in conn.execute(
            "SELECT id FROM mcp_grants WHERE client_id = ? AND revoked_at IS NULL", (client["id"],)
        ).fetchall():
            revoke_grant_tx(conn, old["id"], "replaced", now)
        grant_id = conn.execute(
            "INSERT INTO mcp_grants (client_id, created_at) VALUES (?, ?)", (client["id"], fmt(now))
        ).lastrowid
        conn.execute(
            """INSERT INTO mcp_auth_codes (code_hash, grant_id, redirect_uri, code_challenge, expires_at)
               VALUES (?, ?, ?, ?, ?)""",
            (secret_hash(code), grant_id, request["redirect_uri"], request["code_challenge"], fmt(now + CODE_TTL)),
        )
        conn.execute("UPDATE mcp_clients SET last_used_at = ? WHERE id = ?", (fmt(now), client["id"]))
    return code


def pkce_matches(verifier, challenge: str) -> bool:
    if not isinstance(verifier, str) or not _VERIFIER_RE.match(verifier):
        return False
    digest = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode()
    return hmac.compare_digest(digest, challenge)


# ------------------------------------------------------------------ jetons

def _issue_tokens(conn, grant_id: int, now: datetime) -> dict:
    access, refresh_token = _new_secret(), _new_secret()
    conn.executemany(
        "INSERT INTO mcp_tokens (grant_id, kind, token_hash, created_at, expires_at) VALUES (?, ?, ?, ?, ?)",
        [
            (grant_id, "access", secret_hash(access), fmt(now), fmt(now + ACCESS_TTL)),
            (grant_id, "refresh", secret_hash(refresh_token), fmt(now), fmt(now + REFRESH_TTL)),
        ],
    )
    conn.execute("DELETE FROM mcp_tokens WHERE grant_id = ? AND expires_at < ?",
                 (grant_id, fmt(now - timedelta(days=1))))
    return {"access_token": access, "token_type": "Bearer", "expires_in": int(ACCESS_TTL.total_seconds()),
            "refresh_token": refresh_token, "scope": SCOPE}


def _grant_active(conn, grant_id: int) -> bool:
    row = conn.execute("SELECT revoked_at FROM mcp_grants WHERE id = ?", (grant_id,)).fetchone()
    return row is not None and row["revoked_at"] is None


def exchange_code(conn, client: dict, code, redirect_uri, verifier, now: datetime | None = None) -> dict:
    now = now or utcnow()
    if not isinstance(code, str) or not code or len(code) > 100:
        raise OAuthError("invalid_grant", "invalid code")
    failure = None
    with conn:
        row = conn.execute(
            """SELECT a.*, gr.client_id AS grant_client FROM mcp_auth_codes a
               JOIN mcp_grants gr ON gr.id = a.grant_id WHERE a.code_hash = ?""",
            (secret_hash(code),),
        ).fetchone()
        if row is None or row["grant_client"] != client["id"]:
            failure = "invalid code"
        elif row["used_at"]:
            revoke_grant_tx(conn, row["grant_id"], "code_reuse", now)
            failure = "code already used"
        elif row["expires_at"] <= fmt(now):
            failure = "code expired"
        elif redirect_uri != row["redirect_uri"]:
            failure = "redirect_uri mismatch"
        elif not pkce_matches(verifier, row["code_challenge"]):
            failure = "PKCE verification failed"
        elif not _grant_active(conn, row["grant_id"]):
            failure = "access revoked"
        else:
            conn.execute("UPDATE mcp_auth_codes SET used_at = ? WHERE code_hash = ?", (fmt(now), row["code_hash"]))
            return _issue_tokens(conn, row["grant_id"], now)
    raise OAuthError("invalid_grant", failure)


def refresh(conn, client: dict, token, now: datetime | None = None) -> dict:
    now = now or utcnow()
    if not isinstance(token, str) or not token or len(token) > 100:
        raise OAuthError("invalid_grant", "invalid refresh token")
    failure = None
    with conn:
        row = conn.execute(
            """SELECT t.*, gr.client_id AS grant_client FROM mcp_tokens t
               JOIN mcp_grants gr ON gr.id = t.grant_id WHERE t.token_hash = ? AND t.kind = 'refresh'""",
            (secret_hash(token),),
        ).fetchone()
        if row is None or row["grant_client"] != client["id"]:
            failure = "invalid refresh token"
        elif row["revoked_at"]:
            revoke_grant_tx(conn, row["grant_id"], "refresh_reuse", now)  # vol probable
            failure = "refresh token revoked"
        elif row["expires_at"] <= fmt(now):
            failure = "refresh token expired"
        elif not _grant_active(conn, row["grant_id"]):
            failure = "access revoked"
        else:
            conn.execute("UPDATE mcp_tokens SET revoked_at = ? WHERE id = ?", (fmt(now), row["id"]))
            return _issue_tokens(conn, row["grant_id"], now)
    raise OAuthError("invalid_grant", failure)


def revoke_token(conn, client: dict, token, now: datetime | None = None) -> None:
    """RFC 7009 : le client abandonne un jeton → sa connexion est révoquée. Jeton inconnu : rien."""
    if not isinstance(token, str) or not token or len(token) > 200:
        return
    now = now or utcnow()
    with conn:
        row = conn.execute(
            """SELECT t.grant_id, gr.client_id FROM mcp_tokens t JOIN mcp_grants gr ON gr.id = t.grant_id
               WHERE t.token_hash = ?""",
            (secret_hash(token),),
        ).fetchone()
        if row is not None and row["client_id"] == client["id"]:
            revoke_grant_tx(conn, row["grant_id"], "client", now)


def authenticate(conn, access_token: str | None, now: datetime | None = None) -> dict | None:
    """Jeton d'accès (en-tête Authorization) → {grant_id, client_name}, ou None."""
    if not access_token or len(access_token) > 100:
        return None
    now = now or utcnow()
    row = conn.execute(
        """SELECT t.grant_id, t.expires_at, t.revoked_at, gr.revoked_at AS grant_revoked, c.name
           FROM mcp_tokens t JOIN mcp_grants gr ON gr.id = t.grant_id JOIN mcp_clients c ON c.id = gr.client_id
           WHERE t.token_hash = ? AND t.kind = 'access'""",
        (secret_hash(access_token),),
    ).fetchone()
    if row is None or row["revoked_at"] or row["grant_revoked"] or row["expires_at"] <= fmt(now):
        return None
    return {"grant_id": row["grant_id"], "client_name": row["name"]}


# ------------------------------------------------------------------ « Mes connexions IA »

def list_grants(conn) -> list[dict]:
    return [dict(r) for r in conn.execute(
        """SELECT gr.id, gr.created_at, gr.last_used_at, c.name AS client_name,
                  (SELECT COUNT(*) FROM mcp_audit a WHERE a.grant_id = gr.id) AS calls
           FROM mcp_grants gr JOIN mcp_clients c ON c.id = gr.client_id
           WHERE gr.revoked_at IS NULL ORDER BY gr.created_at DESC"""
    )]


def revoke_grant(conn, grant_id: int) -> bool:
    with conn:
        return revoke_grant_tx(conn, grant_id, "owner", utcnow())


def touch_grant(conn, grant_id: int) -> None:
    with conn:
        conn.execute("UPDATE mcp_grants SET last_used_at = ? WHERE id = ?", (fmt(utcnow()), grant_id))
