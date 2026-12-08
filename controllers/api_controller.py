#!/usr/bin/env python3
"""
API JSON (préfixe /api).

Les transactions sont en SQLite (db/). Le navigateur reçoit toujours un CSV au format
parser.COLNAMES (/api/load_releve) : le front n'a pas eu à changer avec le stockage.
"""

from __future__ import annotations

import logging
import os
import tempfile
from datetime import date as _date
from functools import wraps
from pathlib import Path

from flask import Blueprint, Response, jsonify, request

import parser as tx
from db.connection import get_db
from db.repository import Repository, RowError, row_to_record
from services import budget_service, categorize_service
from services.auth_service import AuthService
from services.credentials_service import TRCredentials
from services.security_service import SecurityService
from services.tr_session_store import TRSessionStore
from services.tr_sync_service import TRSyncService

logger = logging.getLogger(__name__)

api_bp = Blueprint("api", __name__)

security = SecurityService()
auth = AuthService()

MAX_FILE_SIZE = 3 * 1024 * 1024  # 3 Mo
FIXED_KEY = "analysis.fixed"  # {"merchants": {nom: true|false}} : choix manuels
OWNER = "owner"  # appli mono-utilisateur : identifiant fixe pour TRSessionStore
VALID_STATUSES = ("", tx.STATUS_ACTIVE, tx.STATUS_CANCELLED, tx.STATUS_INTERNAL)


def repo() -> Repository:
    return Repository(get_db())


# ---------------------------------------------------------------------------
# Décorateurs
# ---------------------------------------------------------------------------

def require_security(f):
    """Anti-bot + limite de débit générique."""
    @wraps(f)
    def decorated(*args, **kwargs):
        if security.is_bot_request():
            return jsonify({"error": "Accès refusé"}), 403
        if not security.check_rate_limit():
            return jsonify({"error": "Trop de requêtes"}), 429
        return f(*args, **kwargs)
    return decorated


def require_login(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not auth.is_authenticated(repo()):
            return jsonify({"error": "Authentification requise.", "auth_required": True}), 401
        return f(*args, **kwargs)
    return decorated


def _validate_pdf_upload():
    if "pdf" not in request.files:
        return jsonify({"error": "Champ 'pdf' manquant"}), 400
    fichier = request.files["pdf"]
    fichier.stream.seek(0, 2)
    size = fichier.stream.tell()
    fichier.stream.seek(0)
    if size > MAX_FILE_SIZE:
        return jsonify({"error": "Fichier trop volumineux (max 3 Mo)"}), 413
    if not fichier.filename or not fichier.filename.lower().endswith(".pdf"):
        return jsonify({"error": "Le fichier doit être un PDF"}), 400
    return None


def _save(r: Repository, rows, source: str, **kw):
    """save_rows avec une erreur lisible si une ligne est invalide."""
    try:
        return r.save_rows(rows, source=source, **kw)
    except RowError as e:
        raise ValueError(f"Ligne invalide, rien n'a été enregistré : {e}") from None


# ---------------------------------------------------------------------------
# Santé
# ---------------------------------------------------------------------------

@api_bp.route("/health")
def health():
    try:
        n = repo().count()
        db_ok = True
    except Exception:
        logger.exception("health: base inaccessible")
        n, db_ok = None, False
    return jsonify({
        "status": "ok" if db_ok else "error",
        "version": os.getenv("APP_VERSION") or "dev",
        "db": db_ok,
        "transactions": n,
    }), (200 if db_ok else 503)


# ---------------------------------------------------------------------------
# Authentification
# ---------------------------------------------------------------------------

@api_bp.route("/auth/status")
def auth_status():
    r = repo()
    user, stored = auth.credentials(r)
    return jsonify({
        "authenticated": auth.is_authenticated(r),
        "configured": bool(user and stored),
    })


@api_bp.route("/auth/login", methods=["POST"])
@require_security
def auth_login():
    body = request.get_json(silent=True) or {}
    username = str(body.get("username") or "").strip()
    password = str(body.get("password") or "")
    ip = auth.client_ip()

    # Honeypot anti-bot : le champ "website" doit rester vide
    if body.get("website"):
        logger.warning("Honeypot déclenché — IP: %s", ip)
        return jsonify({"ok": True}), 200

    locked, remaining = auth.is_locked(ip)
    if locked:
        return jsonify({"error": f"Trop de tentatives. Réessaie dans {remaining} s.",
                        "locked": True, "retry_after": remaining}), 429
    if auth.too_fast(ip):
        return jsonify({"error": "Patiente un instant avant de réessayer.",
                        "retry_after": 1.5}), 429
    if not username or not password:
        return jsonify({"error": "Identifiant et mot de passe requis."}), 400

    r = repo()
    user, stored = auth.credentials(r)
    if not (user and stored):
        return jsonify({"error": "Aucun compte configuré : lance scripts/set_password.py "
                                 "sur le serveur."}), 503

    if not auth.check(r, username, password):
        left = auth.record_failure(ip)
        if left == 0:
            return jsonify({"error": "Identifiants incorrects. Accès bloqué 15 minutes.",
                            "locked": True}), 429
        return jsonify({"error": f"Identifiants incorrects. {left} essai(s) restant(s).",
                        "remaining_attempts": left}), 403

    auth.record_success(ip)
    auth.open_session(r)
    return jsonify({"ok": True})


@api_bp.route("/auth/logout", methods=["POST"])
def auth_logout():
    auth.close_session()
    return jsonify({"ok": True})


# ---------------------------------------------------------------------------
# Catégories
# ---------------------------------------------------------------------------

@api_bp.route("/categories")
@require_login
def categories():
    return jsonify({"categories": list(tx.load_categories_json().get("categories", {}).keys())})


@api_bp.route("/categories/full")
@require_login
def categories_full():
    data = tx.load_categories_json()
    # Mes règles (base) par-dessus les règles par défaut (cathegorie.json)
    data.setdefault("known_merchants", {}).update(repo().merchant_rules())
    return jsonify(data)


@api_bp.route("/categorie", methods=["POST"])
@require_login
def update_category():
    """
    Catégorie d'un ou plusieurs marchands -> règles en base + recatégorisation.
    Body : {"merchant": "...", "category": "..."} ou {"updates": [{...}, ...]}
    """
    data = request.get_json(silent=True) or {}
    raw = data.get("updates")
    if not isinstance(raw, list) or not raw:
        raw = [{"merchant": data.get("merchant"), "category": data.get("category")}]
    updates = [((i.get("merchant") or "").strip(), (i.get("category") or "").strip())
               for i in raw if isinstance(i, dict)]
    updates = [(m, c) for m, c in updates if m and c]
    if not updates:
        return jsonify({"error": "Aucune mise à jour valide (marchand + catégorie requis)"}), 400
    for _, c in updates:
        if not tx.category_exists(c):
            return jsonify({"error": f"Catégorie inconnue : {c!r}"}), 400

    try:
        n = categorize_service.apply(repo(), updates)
    except RowError as e:
        return jsonify({"error": f"Ligne invalide, rien n'a été enregistré : {e}"}), 400
    if len(updates) == 1:
        message = f"Marchand '{updates[0][0]}' → '{updates[0][1]}'. {n} ligne(s) mises à jour."
    else:
        message = f"{len(updates)} marchand(s) recatégorisés. {n} ligne(s) mises à jour au total."
    return jsonify({"ok": True, "message": message, "transactions": n,
                    "updated_merchants": len(updates)})


# ---------------------------------------------------------------------------
# Relevé
# ---------------------------------------------------------------------------

def _refresh_rows(r: Repository) -> list[list[str]]:
    """Règles actuelles + détection des paires annulées (un statut posé reste sticky). Lignes TR."""
    try:
        n = categorize_service.refresh(r)
    except RowError as e:
        logger.warning("refresh impossible : %s", e)
        n = 0
    if n:
        logger.info("refresh : %d ligne(s) mises à jour", n)
    return r.load_rows()


@api_bp.route("/load_releve")
@require_login
def load_releve():
    """Toutes les transactions, en CSV (format parser.COLNAMES)."""
    r = repo()
    rows = _refresh_rows(r)
    if not rows:
        return jsonify({"error": "Aucune transaction : importe un relevé ou synchronise TR."}), 404
    return Response(tx.rows_to_csv_text(rows), mimetype="text/csv; charset=utf-8")


@api_bp.route("/data")
@require_login
def data():
    """
    Tout ce dont l'interface a besoin, en un appel JSON : transactions (montants en
    centimes, négatif = sortie), catégories, dépenses fixes, état Trade Republic.
    """
    r = repo()
    _refresh_rows(r)
    records = categorize_service.all_records(r)
    keep = ("id", "date", "type", "amount_cents", "description", "merchant", "category", "status", "account")
    labels = {a["code"]: a["label"] for a in r.accounts()}
    last_sync = r.get_kv("tr.last_sync") or {}
    return jsonify({
        "transactions": [{k: rec[k] for k in keep} for rec in records],
        "categories": list(tx.load_categories_json().get("categories", {}).keys()),
        "fixed": r.get_kv(FIXED_KEY) or {"merchants": {}},
        "budgets": budget_service.get(r),
        "tr": {"balance": r.tr_balance(), "last_sync_at": last_sync.get("last_sync_at")},
        "accounts": [{"code": c, "label": labels[c], "balance_cents": next(
            (x["balance_cents"] for x in reversed(records) if x["account"] == c and x["balance_cents"] is not None), None)}
            for c in labels],
        "version": os.getenv("APP_VERSION") or "dev",
    })


@api_bp.route("/fixed", methods=["POST"])
@require_login
def set_fixed():
    """
    Marque un marchand comme dépense fixe (prévisible) ou non.
    Body : {"merchant": "...", "fixed": true|false|null} (null = revenir à la détection auto).
    """
    body = request.get_json(silent=True) or {}
    merchant = str(body.get("merchant") or "").strip()
    fixed = body.get("fixed")
    if not merchant or fixed not in (True, False, None):
        return jsonify({"error": "marchand et fixed (true/false/null) requis"}), 400
    r = repo()
    data = r.get_kv(FIXED_KEY) or {"merchants": {}}
    if fixed is None:
        data["merchants"].pop(merchant, None)
    else:
        data["merchants"][merchant] = fixed
    r.set_kv(FIXED_KEY, data)
    return jsonify({"ok": True, "fixed": data})


@api_bp.route("/budgets", methods=["POST"])
@require_login
def set_budgets():
    """Budgets mensuels. Body : {"budgets": {"catégorie": centimes | null}} (null = retirer)."""
    body = request.get_json(silent=True) or {}
    changes = body.get("budgets")
    if not isinstance(changes, dict) or not changes:
        return jsonify({"error": "budgets requis"}), 400
    try:
        budgets = budget_service.update(repo(), changes)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    return jsonify({"ok": True, "budgets": budgets})


# ---------------------------------------------------------------------------
# Notifications push
# ---------------------------------------------------------------------------

@api_bp.route("/push")
@require_login
def push_state():
    from notify import push, webpush

    conn = repo().conn
    vapid = webpush.Vapid.from_env()
    return jsonify({"configured": vapid is not None, "public_key": vapid.public_key_b64 if vapid else None,
                    "devices": push.devices(conn), "prefs": push.prefs(conn), "kinds": [list(kv) for kv in push.KINDS.items()],
                    "recent": push.recent(conn)})


@api_bp.route("/push/subscribe", methods=["POST"])
@require_login
def push_subscribe():
    from notify import push

    body = request.get_json(silent=True) or {}
    sub = push.valid_subscription(body.get("subscription"))
    if sub is None:
        return jsonify({"error": "Abonnement invalide."}), 400
    push.subscribe(repo().conn, sub, str(body.get("device") or "")[:80])
    return jsonify({"ok": True})


@api_bp.route("/push/unsubscribe", methods=["POST"])
@require_login
def push_unsubscribe():
    from notify import push

    endpoint = str((request.get_json(silent=True) or {}).get("endpoint") or "")
    return jsonify({"ok": push.unsubscribe(repo().conn, endpoint)})


@api_bp.route("/push/prefs", methods=["POST"])
@require_login
def push_prefs():
    from notify import push

    changes = (request.get_json(silent=True) or {}).get("prefs")
    if not isinstance(changes, dict):
        return jsonify({"error": "prefs requis"}), 400
    return jsonify({"ok": True, "prefs": push.set_prefs(repo().conn, changes)})


@api_bp.route("/push/test", methods=["POST"])
@require_login
def push_test():
    from notify import push, webpush

    if webpush.Vapid.from_env() is None:
        return jsonify({"error": "Notifications pas encore configurées sur le serveur."}), 503
    n = push.send_all(repo().conn, {"title": "Test Check Trade", "body": "Les notifications marchent sur cet appareil.",
                                    "url": "/", "tag": "test"})
    if not n:
        return jsonify({"error": "Aucun appareil n'a reçu le test (abonnement expiré ?). Réactive les notifications."}), 502
    return jsonify({"ok": True, "sent": n})


@api_bp.route("/imports")
@require_login
def imports_list():
    """Imports par lot (relevés lus par Claude), les plus récents d'abord."""
    return jsonify({"imports": repo().list_imports(20)})


@api_bp.route("/imports/<int:import_id>/undo", methods=["POST"])
@require_login
def import_undo(import_id: int):
    """Annule un import par lot : supprime ses lignes (une copie de la base est faite à chaque déploiement)."""
    n = repo().undo_import(import_id)
    if n is None:
        return jsonify({"error": "Import introuvable ou déjà annulé."}), 404
    logger.info("import %d annulé : %d ligne(s) supprimée(s)", import_id, n)
    return jsonify({"ok": True, "deleted": n})


@api_bp.route("/export.csv")
@require_login
def export_csv():
    """Export téléchargeable (ouvrable dans Excel : séparateur ';', UTF-8 avec BOM)."""
    text = "﻿" + tx.rows_to_csv_text(repo().load_rows())
    name = f"check-trade-{_date.today().isoformat()}.csv"
    return Response(text, mimetype="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f"attachment; filename={name}"})


@api_bp.route("/transaction/status", methods=["POST"])
@require_login
def transaction_status():
    """STATUS d'une transaction : "" | active | annulee | interne."""
    body = request.get_json(silent=True) or {}
    status = (body.get("status") or "").strip()
    if status not in VALID_STATUSES:
        return jsonify({"error": f"Statut invalide : {status!r}"}), 400

    r = repo()
    account = r.account_of(int(body["id"])) if str(body.get("id") or "").isdigit() else None
    rows = r.load_rows(account or "tr")
    idx = tx.find_row_index(
        rows,
        row_id=str(body.get("id") or ""),
        tr_id=body.get("tr_id") or "",
        date_str=body.get("date") or "",
        type_=body.get("type") or "",
        money_in=body.get("money_in") or "",
        money_out=body.get("money_out") or "",
        description=body.get("description") or "",
    )
    if idx is None:
        return jsonify({"error": "Transaction introuvable."}), 404
    rows[idx][9] = status
    _save(r, [rows[idx]], source="manual", account=account or "tr")
    return jsonify({"ok": True, "status": status})


@api_bp.route("/transaction/manual", methods=["POST"])
@require_login
def transaction_manual():
    """Transaction saisie à la main (par défaut STATUS="interne", exclue des totaux)."""
    body = request.get_json(silent=True) or {}
    date_iso = (body.get("date") or "").strip()
    direction = (body.get("direction") or "").strip()
    description = (body.get("description") or "").strip()
    category = (body.get("category") or "").strip()
    status = (body.get("status") if body.get("status") is not None else tx.STATUS_INTERNAL).strip()
    try:
        amount = float(body.get("amount"))
    except (TypeError, ValueError):
        amount = 0.0

    if direction not in ("in", "out"):
        return jsonify({"error": "Champ « direction » doit valoir 'in' ou 'out'."}), 400
    if amount <= 0:
        return jsonify({"error": "Montant invalide."}), 400
    if not description:
        return jsonify({"error": "Description requise."}), 400
    if not category or not tx.category_exists(category):
        return jsonify({"error": "Catégorie requise (existante)."}), 400
    if status not in VALID_STATUSES:
        return jsonify({"error": f"Statut invalide : {status!r}"}), 400
    try:
        _date.fromisoformat(date_iso)
    except ValueError:
        return jsonify({"error": "Date invalide (attendu YYYY-MM-DD)."}), 400

    r = repo()
    row = tx.build_manual_transaction_row(date_iso, direction, amount, description, category, status)
    r.set_merchant_rule(row[6], category)
    _save(r, [row], source="manual")
    return jsonify({"ok": True, "transaction": row})


@api_bp.route("/releve/pdf", methods=["POST"])
@require_login
def releve_pdf():
    """Import d'un relevé PDF Trade Republic, fusionné sans doublon."""
    err = _validate_pdf_upload()
    if err:
        return err

    fd, path = tempfile.mkstemp(suffix=".pdf")
    os.close(fd)
    tmp_pdf = Path(path)
    try:
        request.files["pdf"].save(tmp_pdf)
        new_rows = tx.extraire_transactions(tmp_pdf)
    except Exception as e:
        logger.exception("Lecture PDF impossible")
        return jsonify({"error": f"PDF illisible : {type(e).__name__}"}), 400
    finally:
        tmp_pdf.unlink(missing_ok=True)

    r = repo()
    rows, added, skipped = tx.merge_rows(r.load_rows(), new_rows)
    rows = tx.recategorize_rows(rows, user_known_merchants=r.merchant_rules())
    try:
        _save(r, rows, source="pdf")
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    r.log_import("pdf", added, skipped)
    return jsonify({
        "ok": True, "added": added, "skipped_duplicates": skipped, "total": len(rows),
        "message": f"+{added} transaction(s), {skipped} doublons ignorés",
    })


@api_bp.route("/maintenance/dedupe", methods=["POST"])
@require_login
def maintenance_dedupe():
    """Supprime les doublons de contenu (ancien bug de dédoublonnage avant TR_ID)."""
    r = repo()
    kept, removed = tx.dedupe_rows(r.load_rows())
    _save(r, kept, source="dedupe", allow_delete=True)
    return jsonify({"ok": True, "removed": removed, "total": len(kept),
                    "message": f"{removed} doublon(s) supprimé(s) — {len(kept)} ligne(s) restantes."})


# ---------------------------------------------------------------------------
# Synchro Trade Republic
# ---------------------------------------------------------------------------

@api_bp.route("/tr/sync/init", methods=["POST"])
@require_login
def tr_sync_init():
    """
    ÉTAPE 1 — Body : {"phone": "+33...", "pin": "1234"} (PIN Trade Republic).
    L'app TR reçoit un code, à renvoyer via /tr/sync/verify. Aucun identifiant TR stocké :
    l'instance pytr reste en RAM (TTL 5 min) le temps de l'étape 2.
    """
    if not request.is_json:
        return jsonify({"error": "Content-Type doit être application/json"}), 415
    payload = request.get_json(silent=True) or {}
    force_full = bool(payload.get("full"))
    try:
        tr_creds = TRCredentials.from_request(payload)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    payload = None

    try:
        init_result = TRSyncService().initiate(tr_creds)
    except RuntimeError as e:
        logger.error("[/tr/sync/init] initiate KO : %s", e)
        return jsonify({"error": str(e)}), 502
    except Exception:
        logger.error("[/tr/sync/init] exception inattendue")
        return jsonify({"error": "Erreur interne pendant l'initialisation"}), 500
    finally:
        tr_creds = None

    session_id = TRSessionStore().create(api=init_result.api, user_id=OWNER)
    last_event_iso = None if force_full else repo().last_tr_sync()
    return jsonify({
        "ok": True,
        "session_id": session_id,
        "countdown_seconds": init_result.countdown_seconds,
        "needs_code": init_result.needs_code,
        "sync_mode": "incrementale" if last_event_iso else "complete",
        "last_event_iso": last_event_iso,
        "message": (f"Saisis le code de ton application d'authentification ({init_result.countdown_seconds}s)."
                    if init_result.needs_code else
                    f"Confirme la connexion dans l'app Trade Republic ({init_result.countdown_seconds}s)."),
    })


@api_bp.route("/tr/sync/status", methods=["POST"])
@require_login
def tr_sync_status():
    """État de la demande de connexion TR (le front interroge en boucle). Body : {"session_id"}."""
    session_id = ((request.get_json(silent=True) or {}).get("session_id") or "").strip()
    try:
        api = TRSessionStore().get(session_id, expected_user_id=OWNER)
    except KeyError:
        return jsonify({"error": "Session expirée ou invalide. Recommence depuis l'étape 1."}), 410
    return jsonify({"ok": True, "status": TRSyncService.login_status(api)})


@api_bp.route("/tr/sync/verify", methods=["POST"])
@require_login
def tr_sync_verify():
    """
    ÉTAPE 2 — Body : {"session_id": "...", "code": ""} (connexion confirmée dans l'app TR)
    ou {"session_id": "...", "code": "123456"} (appli d'authentification).
    L'instance pytr est détruite après, succès ou échec.
    """
    if not request.is_json:
        return jsonify({"error": "Content-Type doit être application/json"}), 415
    payload = request.get_json(silent=True) or {}
    session_id = (payload.get("session_id") or "").strip()
    code = (payload.get("code") or "").strip()
    force_full = bool(payload.get("full"))
    payload = None

    if not session_id:
        return jsonify({"error": "session_id manquant"}), 400
    # Code vide = connexion confirmée dans l'app TR ; sinon code d'appli d'authentification.
    if code and (not code.isdigit() or not 4 <= len(code) <= 8):
        return jsonify({"error": "code invalide (4-8 chiffres)"}), 400

    store = TRSessionStore()
    try:
        api = store.get(session_id, expected_user_id=OWNER)
    except KeyError:
        return jsonify({"error": "Session expirée ou invalide. Recommence depuis l'étape 1."}), 410

    r = repo()
    try:
        result = TRSyncService().complete_and_sync(
            api=api,
            verify_code=code,
            existing_rows=r.load_rows(),
            user_known_merchants=r.merchant_rules(),
            # force_full : ignore le curseur, re-récupère tout l'historique
            not_before_iso=None if force_full else r.last_tr_sync(),
        )
    except RuntimeError as e:
        logger.error("[/tr/sync/verify] sync KO : %s", e)
        return jsonify({"error": str(e)}), 502
    except Exception:
        logger.error("[/tr/sync/verify] exception inattendue")
        return jsonify({"error": "Erreur interne pendant la synchronisation"}), 500
    finally:
        store.delete(session_id)
        api = None

    try:
        _save(r, result.rows or [], source="tr_sync")
    except ValueError as e:
        return jsonify({"error": str(e)}), 500
    r.log_import("tr_sync", result.added, result.skipped,
                 "complete" if result.was_full_sync else "incrementale")
    if result.latest_event_iso:
        r.save_last_tr_sync(result.latest_event_iso)
    if result.cash_amount and result.cash_currency:
        r.save_tr_balance(result.cash_amount, result.cash_currency)

    mode = "complete" if result.was_full_sync else "incrementale"
    return jsonify({
        "ok": True,
        "added": result.added,
        "skipped": result.skipped,
        "total": result.total,
        "portfolio_lines": result.portfolio_lines,
        "cash_amount": result.cash_amount,
        "cash_currency": result.cash_currency,
        "sync_mode": mode,
        "message": (f"Sync {mode} : +{result.added} transaction(s) ajoutée(s), "
                    f"{result.skipped} doublon(s) ignoré(s) — {result.total} ligne(s) au total."),
    })


@api_bp.route("/tr/balance")
@require_login
def tr_balance():
    """Dernier solde espèces TR connu (lu en base, aucun appel à TR)."""
    balance = repo().tr_balance()
    if not balance:
        return jsonify({"ok": True, "known": False})
    return jsonify({"ok": True, "known": True, "amount": balance["amount"],
                    "currency": balance["currency"], "updated_at": balance.get("updated_at")})
