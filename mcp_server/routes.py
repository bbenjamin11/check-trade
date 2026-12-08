"""Points d'entrée HTTP du connecteur IA : `/mcp`, découverte OAuth (`/.well-known/…`), serveur
d'autorisation (`/oauth/…`) et gestion des connexions depuis l'appli (`/api/mcp/…`).

Couches de sécurité d'une requête /mcp :
1. nginx : HTTPS ;
2. en-tête Origin refusé s'il vient d'un autre site (attaque par un navigateur) ;
3. taille et type (JSON) du corps ;
4. jeton d'accès (en-tête Authorization seulement) → connexion active ; jetons invalides à répétition → 429 ;
5. paramètres validés (registry), quota par heure, chaque appel noté dans mcp_audit ;
6. aucune trace d'erreur vers le client.

Désactivable : MCP_ENABLED=0 → toutes ces adresses répondent 404.
Adresse publique : SITE_URL (.env) si défini, sinon déduite de la requête (X-Forwarded-Proto + Host).
"""
from __future__ import annotations

import base64
import binascii
import json
import os
import secrets
import threading
import time
from urllib.parse import parse_qsl, unquote, urlencode, urlsplit, urlunsplit

from flask import Blueprint, abort, current_app, jsonify, redirect, render_template_string, request, session

from db.connection import get_db
from db.repository import Repository
from services.auth_service import AuthService

from . import oauth, protocol

MAX_BODY = 256 * 1024
PENDING_TTL = 600  # secondes pour cliquer « Autoriser »
LIMITS = {"register": (20, 3600.0), "token": (60, 60.0), "bad_token": (30, 60.0)}
_hits: dict[str, list[float]] = {}
_hits_lock = threading.Lock()
auth = AuthService()

mcp_bp = Blueprint("mcp", __name__)


def _limited(kind: str) -> bool:
    if os.environ.get("AUTH_RATE_LIMIT") == "0":
        return False
    limit, window = LIMITS[kind]
    key, now = f"{kind}:{auth.client_ip()}", time.monotonic()
    with _hits_lock:
        hits = [t for t in _hits.get(key, []) if now - t < window]
        hits.append(now)
        _hits[key] = hits
        return len(hits) > limit


def base_url() -> str:
    site = os.environ.get("SITE_URL", "").strip().rstrip("/")
    if site:
        return site
    host = request.host
    proto = request.headers.get("X-Forwarded-Proto") or request.scheme
    if not host.split(":")[0] in ("localhost", "127.0.0.1"):
        proto = "https"
    return f"{proto}://{host}"


def _no_store(response):
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    return response


def _json(data, status: int = 200, **headers):
    response = jsonify(data)
    response.status_code = status
    for key, value in headers.items():
        response.headers[key.replace("_", "-")] = value
    return _no_store(response)


def _oauth_error(exc: oauth.OAuthError):
    headers = {}
    if exc.status == 401 and request.headers.get("Authorization", "").startswith("Basic "):
        headers["WWW_Authenticate"] = 'Basic realm="check-trade"'
    return _json(exc.body(), exc.status, **headers)


def _with_query(uri: str, params: dict) -> str:
    parts = urlsplit(uri)
    query = parse_qsl(parts.query, keep_blank_values=True) + [(k, v) for k, v in params.items() if v]
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), ""))


@mcp_bp.before_request
def enabled():
    if os.environ.get("MCP_ENABLED", "1") == "0":
        abort(404)


# ------------------------------------------------------------------ découverte

def _protected_resource():
    return _json({
        "resource": base_url() + "/mcp",
        "authorization_servers": [base_url()],
        "scopes_supported": [oauth.SCOPE],
        "bearer_methods_supported": ["header"],
        "resource_name": "Check Trade",
    })


mcp_bp.add_url_rule("/.well-known/oauth-protected-resource", "resource_metadata_root", _protected_resource)
mcp_bp.add_url_rule("/.well-known/oauth-protected-resource/mcp", "resource_metadata", _protected_resource)


@mcp_bp.route("/.well-known/oauth-authorization-server")
def authorization_server_metadata():
    base = base_url()
    return _json({
        "issuer": base,
        "authorization_endpoint": base + "/oauth/authorize",
        "token_endpoint": base + "/oauth/token",
        "registration_endpoint": base + "/oauth/register",
        "revocation_endpoint": base + "/oauth/revoke",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": list(oauth.AUTH_METHODS),
        "revocation_endpoint_auth_methods_supported": list(oauth.AUTH_METHODS),
        "scopes_supported": [oauth.SCOPE],
        "authorization_response_iss_parameter_supported": True,
    })


# ------------------------------------------------------------------ enregistrement (RFC 7591)

@mcp_bp.route("/oauth/register", methods=["POST"])
def register():
    if _limited("register"):
        return _json({"error": "too_many_requests", "error_description": "try again later"}, 429, Retry_After="3600")
    if (request.content_length or 0) > 16 * 1024:
        return _json({"error": "invalid_client_metadata", "error_description": "metadata too large"}, 400)
    try:
        return _json(oauth.register_client(get_db(), request.get_json(silent=True)), 201)
    except oauth.OAuthError as exc:
        return _oauth_error(exc)


# ------------------------------------------------------------------ consentement

CONSENT = """<!doctype html>
<html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow"><title>Autoriser l'accès — Check Trade</title>
<link rel="icon" href="/static/icons/favicon-32.png">
<style>
body{margin:0;min-height:100vh;background:#F3F4F6;color:#111827;font-family:Inter,system-ui,sans-serif;display:flex;justify-content:center}
main{width:100%;max-width:440px;padding:32px 20px;box-sizing:border-box;display:flex;flex-direction:column;gap:18px}
.card{background:#fff;border-radius:20px;padding:20px;display:flex;flex-direction:column;gap:12px}
h1{margin:0;font-size:22px} p,li{color:#374151;line-height:1.5;margin:0} ul{margin:0;padding-left:20px}
label{display:flex;flex-direction:column;gap:6px;font-size:13px;font-weight:600}
input{min-height:46px;border:1px solid #D1D5DB;border-radius:12px;padding:0 12px;font:inherit;font-size:16px}
.row{display:flex;gap:10px} button{flex:1;min-height:50px;border-radius:14px;font:inherit;font-size:16px;font-weight:600;cursor:pointer}
.ok{background:#2F5BEA;color:#fff;border:0} .no{background:#fff;color:#111827;border:1px solid #D1D5DB}
.err{background:#FEE2E2;color:#7F1D1D;border-radius:12px;padding:12px}
</style></head><body><main>
<div style="display:flex;align-items:center;gap:12px"><img src="/static/icons/icon-192.png" width="48" height="48" alt=""><h1>Check Trade</h1></div>
{% if fatal %}<div class="card"><div class="err">{{ fatal }}</div><a href="/">Retour à l'appli</a></div>
{% else %}
<form class="card" method="post" action="/oauth/authorize">
  <p><b>{{ client_name }}</b> demande l'accès à tes dépenses.</p>
  <p style="font-size:13px;color:#5B6472">Retour vers : {{ redirect_host }}</p>
  <ul>
    <li><b>Lire</b> toutes tes opérations, catégories et totaux (ces données partent chez le fournisseur de l'IA).</li>
    <li><b>Classer</b> : créer des règles marchand → catégorie, marquer une opération annulée / interne, une dépense fixe.</li>
    <li>Jamais : supprimer, ni toucher à Trade Republic.</li>
  </ul>
  <p style="font-size:13px;color:#5B6472">Révocable à tout moment : appli → bouton + → Connexions IA.</p>
  {% if error %}<div class="err" role="alert">{{ error }}</div>{% endif %}
  {% if need_login %}
  <label>Identifiant<input name="username" autocomplete="username" required></label>
  <label>Mot de passe<input name="password" type="password" autocomplete="current-password" required></label>
  <input name="website" tabindex="-1" autocomplete="off" aria-hidden="true" style="position:absolute;left:-9999px;width:1px;height:1px">
  {% endif %}
  <input type="hidden" name="nonce" value="{{ nonce }}">
  <div class="row"><button class="no" name="decision" value="deny" formnovalidate>Refuser</button>
  <button class="ok" name="decision" value="approve">Autoriser</button></div>
</form>{% endif %}
</main></body></html>"""


def _page(status: int = 200, **ctx):
    resp = current_app.make_response((render_template_string(CONSENT, **ctx), status))
    resp.headers["X-Frame-Options"] = "DENY"
    return _no_store(resp)


def _show_consent(client: dict, pending: dict, error: str | None = None, status: int = 200):
    nonce = secrets.token_urlsafe(16)
    session["mcp_oauth"] = {**pending, "nonce": nonce, "at": int(time.time())}
    return _page(status, client_name=client["name"], redirect_host=urlsplit(pending["redirect_uri"]).netloc,
                 nonce=nonce, error=error, need_login=not auth.is_authenticated(Repository(get_db())))


@mcp_bp.route("/oauth/authorize", methods=["GET"])
def authorize():
    conn = get_db()
    try:
        client, pending = oauth.check_authorize_request(conn, request.args)
    except oauth.OAuthError as exc:
        if exc.status != 302:
            return _page(400, fatal="Demande d'autorisation invalide (application inconnue ou adresse de retour refusée).")
        client = oauth.get_client(conn, request.args.get("client_id"))
        uri = request.args.get("redirect_uri") or client["redirect_uris"][0]
        return redirect(_with_query(uri, {"error": exc.error, "error_description": exc.description,
                                          "state": request.args.get("state"), "iss": base_url()}))
    return _show_consent(client, pending)


@mcp_bp.route("/oauth/authorize", methods=["POST"])
def authorize_decision():
    pending = session.get("mcp_oauth")
    if (not pending or not secrets.compare_digest(str(pending.get("nonce", "")), request.form.get("nonce", ""))
            or time.time() - pending.get("at", 0) > PENDING_TTL):
        session.pop("mcp_oauth", None)
        return _page(400, fatal="Demande expirée : relance la connexion depuis Claude.")
    conn = get_db()
    client = oauth.get_client(conn, pending["client_id"])
    if client is None or pending["redirect_uri"] not in client["redirect_uris"]:
        session.pop("mcp_oauth", None)
        return _page(400, fatal="Application inconnue.")
    params = {"state": pending["state"], "iss": base_url()}
    if request.form.get("decision") != "approve":
        session.pop("mcp_oauth", None)
        return redirect(_with_query(pending["redirect_uri"], {"error": "access_denied", **params}))

    repo = Repository(conn)
    if not auth.is_authenticated(repo):
        if request.form.get("website"):
            abort(400)
        ip = auth.client_ip()
        locked, remaining = auth.is_locked(ip)
        if locked:
            return _show_consent(client, pending, f"Trop de tentatives. Réessaie dans {remaining} s.", 429)
        if auth.too_fast(ip):
            return _show_consent(client, pending, "Patiente un instant avant de réessayer.", 429)
        if not auth.check(repo, request.form.get("username", ""), request.form.get("password", "")):
            left = auth.record_failure(ip)
            return _show_consent(client, pending, f"Identifiants incorrects. {left} essai(s) restant(s).", 403)
        auth.record_success(ip)
        auth.open_session(repo)  # vide la session : la demande est déjà lue (pending)
    session.pop("mcp_oauth", None)
    code = oauth.approve(conn, client, pending)
    current_app.logger.info("MCP : accès autorisé pour « %s »", client["name"])
    return redirect(_with_query(pending["redirect_uri"], {"code": code, **params}))


# ------------------------------------------------------------------ jetons

def _client_credentials() -> tuple[str | None, str | None, str]:
    header = request.headers.get("Authorization", "")
    if header.startswith("Basic "):
        try:
            raw = base64.b64decode(header[6:], validate=True).decode("utf-8")
            client_id, _, secret = raw.partition(":")
            return unquote(client_id), unquote(secret), "client_secret_basic"
        except (binascii.Error, UnicodeDecodeError):
            return None, None, "client_secret_basic"
    secret = request.form.get("client_secret")
    return request.form.get("client_id"), secret, "client_secret_post" if secret else "none"


@mcp_bp.route("/oauth/token", methods=["POST"])
def token():
    if _limited("token"):
        return _json({"error": "too_many_requests", "error_description": "try again later"}, 429, Retry_After="60")
    conn = get_db()
    try:
        client_id, secret, method = _client_credentials()
        client = oauth.authenticate_client(conn, client_id, secret, method)
        grant_type = request.form.get("grant_type")
        if grant_type == "authorization_code":
            tokens = oauth.exchange_code(conn, client, request.form.get("code"), request.form.get("redirect_uri"),
                                         request.form.get("code_verifier"))
        elif grant_type == "refresh_token":
            tokens = oauth.refresh(conn, client, request.form.get("refresh_token"))
        else:
            raise oauth.OAuthError("unsupported_grant_type", "grant_type not supported")
    except oauth.OAuthError as exc:
        return _oauth_error(exc)
    return _json(tokens)


@mcp_bp.route("/oauth/revoke", methods=["POST"])
def revoke():
    conn = get_db()
    try:
        client_id, secret, method = _client_credentials()
        client = oauth.authenticate_client(conn, client_id, secret, method)
    except oauth.OAuthError as exc:
        return _oauth_error(exc)
    oauth.revoke_token(conn, client, request.form.get("token"))
    return _no_store(current_app.make_response(("", 200)))


# ------------------------------------------------------------------ protocole MCP

def _unauthorized(error: str | None = None):
    challenge = (f'Bearer resource_metadata="{base_url()}/.well-known/oauth-protected-resource/mcp", '
                 f'scope="{oauth.SCOPE}"')
    if error:
        challenge += f', error="{error}"'
    return _json({"error": error or "unauthorized"}, 401, WWW_Authenticate=challenge)


@mcp_bp.route("/mcp", methods=["GET", "DELETE"])
def mcp_other():
    return _no_store(current_app.make_response(("", 405, {"Allow": "POST"})))


@mcp_bp.route("/mcp", methods=["POST"])
def mcp_endpoint():
    origin = request.headers.get("Origin")
    if origin and origin.rstrip("/") != base_url():
        return _json({"error": "origin not allowed"}, 403)
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        return _unauthorized()
    conn = get_db()
    ctx = oauth.authenticate(conn, header[7:].strip())
    if ctx is None:
        if _limited("bad_token"):
            return _json({"error": "too_many_requests"}, 429, Retry_After="60")
        return _unauthorized("invalid_token")
    version = request.headers.get("MCP-Protocol-Version")
    if version and version not in protocol.PROTOCOL_VERSIONS:
        return _json({"error": f"unsupported MCP-Protocol-Version {version[:20]}"}, 400)
    if (request.content_length or 0) > MAX_BODY:
        return _json({"error": "request too large"}, 413)
    if not (request.mimetype or "").endswith("json"):
        return _json({"error": "Content-Type must be application/json"}, 415)
    try:
        message = json.loads(request.get_data(cache=False, as_text=True)[: MAX_BODY + 1])
    except ValueError:
        return _json({"jsonrpc": "2.0", "id": None, "error": {"code": protocol.PARSE_ERROR, "message": "parse error"}}, 400)
    if isinstance(message, list):
        return _json({"jsonrpc": "2.0", "id": None,
                      "error": {"code": protocol.INVALID_REQUEST, "message": "batches are not supported"}}, 400)
    answer = protocol.handle(conn, message, ctx, current_app.logger)
    if answer is None:
        return _no_store(current_app.make_response(("", 202)))
    return _json(answer)


# ------------------------------------------------------------------ « Connexions IA » (appli)

def _owner_only():
    if not auth.is_authenticated(Repository(get_db())):
        return jsonify({"error": "Authentification requise.", "auth_required": True}), 401
    return None


@mcp_bp.route("/api/mcp/connections")
def connections():
    denied = _owner_only()
    if denied:
        return denied
    conn = get_db()
    activity = [dict(r) for r in conn.execute(
        """SELECT a.created_at, a.tool, a.status, a.detail, c.name AS client_name FROM mcp_audit a
           LEFT JOIN mcp_grants gr ON gr.id = a.grant_id LEFT JOIN mcp_clients c ON c.id = gr.client_id
           ORDER BY a.id DESC LIMIT 30""")]
    return _json({"url": base_url() + "/mcp", "connections": oauth.list_grants(conn), "activity": activity})


@mcp_bp.route("/api/mcp/connections/<int:grant_id>/revoke", methods=["POST"])
def revoke_connection(grant_id: int):
    denied = _owner_only()
    if denied:
        return denied
    if not oauth.revoke_grant(get_db(), grant_id):
        return _json({"error": "Connexion introuvable ou déjà retirée."}, 404)
    return _json({"ok": True})
