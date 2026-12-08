"""Règles des notifications, évaluées par la tâche de fond (notify/scheduler.py) toutes les 15 min.

Chaque règle calcule une clé : tant qu'elle ne change pas, rien n'est renvoyé (notifications_log).
Textes sans montant : ils s'affichent sur l'écran verrouillé.
"""
from __future__ import annotations

import logging
import os
from datetime import date, datetime, timezone
from urllib.parse import quote

from db.repository import Repository
from services import budget_service

from . import push

logger = logging.getLogger(__name__)

DIVERS = "❓ Divers"
SYNC_REMINDER_DAYS = int(os.getenv("SYNC_REMINDER_DAYS", "7"))
SYNC_REPEAT_DAYS = 3
TODO_THRESHOLD = 10
MONTHS = ["janvier", "février", "mars", "avril", "mai", "juin", "juillet", "août", "septembre",
          "octobre", "novembre", "décembre"]


def _spent_by_category(conn, month: str) -> dict[str, int]:
    return {r[0]: r[1] for r in conn.execute(
        "SELECT category, -SUM(amount_cents) FROM v_expenses WHERE month = ? GROUP BY category", (month,))}


def check_budgets(conn, today: date) -> int:
    month = today.strftime("%Y-%m")
    spent = _spent_by_category(conn, month)
    n = 0
    for cat, budget in budget_service.get(Repository(conn)).items():
        s = spent.get(cat, 0)
        if s > budget:
            n += push.notify_once(conn, "budget", f"{month}:{cat}:100", f"Budget dépassé : {cat}",
                                  "Ouvre Check Trade pour voir ce qui a coûté le plus.", f"/?tab=tx&cat={quote(cat)}")
        elif s >= budget * 0.8:
            day_share = today.day / 30
            if s / budget > day_share:  # 80 % atteints plus vite que le mois ne passe
                n += push.notify_once(conn, "budget", f"{month}:{cat}:80", f"80 % du budget : {cat}",
                                      f"Atteint dès le {today.day}. Ouvre Check Trade pour le détail.", "/")
    return n


def check_sync(conn, today: date) -> int:
    last = (Repository(conn).get_kv("tr.last_sync") or {}).get("last_sync_at")
    if not last:
        return 0
    try:
        when = datetime.fromisoformat(last).astimezone(timezone.utc).date()
    except ValueError:
        return 0
    days = (today - when).days
    if days < SYNC_REMINDER_DAYS:
        return 0
    wave = (days - SYNC_REMINDER_DAYS) // SYNC_REPEAT_DAYS
    return push.notify_once(conn, "sync", f"{when}:{wave}", "Synchro Trade Republic à faire",
                            f"Dernière synchro il y a {days} jours. Garde ton téléphone TR à portée pour le code.",
                            "/?action=sync")


def check_todo(conn, today: date) -> int:
    n = conn.execute("SELECT COUNT(*) FROM v_expenses WHERE category = ?", (DIVERS,)).fetchone()[0]
    if n < TODO_THRESHOLD:
        return 0
    year, week, _ = today.isocalendar()
    return push.notify_once(conn, "todo", f"{year}-W{week:02d}", f"{n} dépenses à classer",
                            "Quelques secondes chacune, ou demande à Claude de t'aider.", "/?tab=todo")


def check_monthly(conn, today: date) -> int:
    if today.day > 3:
        return 0
    prev = date(today.year - (today.month == 1), (today.month - 2) % 12 + 1, 1)
    key = prev.strftime("%Y-%m")
    if not conn.execute("SELECT 1 FROM v_expenses WHERE month = ? LIMIT 1", (key,)).fetchone():
        return 0
    return push.notify_once(conn, "monthly", key, f"Bilan de {MONTHS[prev.month - 1]} disponible",
                            "Ce qui a augmenté, ce qui a baissé, tes budgets.", "/?tab=ana")


CHECKS = (check_budgets, check_sync, check_todo, check_monthly)


def run_all(conn, today: date | None = None) -> int:
    """Évalue toutes les règles. Une règle en erreur n'empêche pas les autres."""
    today = today or date.today()
    if not push.ready(conn):
        return 0
    sent = 0
    for check in CHECKS:
        try:
            sent += check(conn, today)
        except Exception:  # noqa: BLE001
            logger.exception("notification : règle %s en erreur", check.__name__)
    return sent


def announce_startup(conn) -> bool:
    """Au démarrage : « nouvelle version » si APP_VERSION a changé, sinon « serveur redémarré »."""
    repo = Repository(conn)
    version = os.getenv("APP_VERSION") or "dev"
    previous = repo.get_kv("notify.last_version")
    repo.set_kv("notify.last_version", version)
    if previous is None or version == "dev":
        return False
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M")
    if version != previous:
        subject = (os.getenv("APP_VERSION_SUBJECT") or "")[:90]
        return push.notify_once(conn, "server", f"version:{version}", "Nouvelle version de Check Trade",
                                subject or f"Version {version} en ligne.", "/")
    return push.notify_once(conn, "server", f"restart:{stamp}", "Check Trade a redémarré",
                            "Le serveur a relancé l'appli (même version). Rien à faire.", "/")
