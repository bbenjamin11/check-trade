"""Budgets mensuels par catégorie (stockés en kv « budgets » : {"categories": {catégorie: centimes}})."""

from __future__ import annotations

import calendar
from datetime import date

import parser as tx
from db.repository import Repository

KEY = "budgets"
MAX_CENTS = 100_000_000  # 1 000 000 € : garde-fou contre une faute de frappe


def get(repo: Repository) -> dict[str, int]:
    return dict((repo.get_kv(KEY) or {}).get("categories", {}))


def update(repo: Repository, changes: dict[str, int | None]) -> dict[str, int]:
    """Applique {catégorie: centimes | None (= retirer)}. Lève ValueError si une valeur est invalide."""
    valid = set(tx.load_categories_json().get("categories", {}))
    budgets = get(repo)
    for cat, cents in changes.items():
        if cat not in valid:
            raise ValueError(f"Catégorie inconnue : {cat}")
        if cents is None:
            budgets.pop(cat, None)
            continue
        if isinstance(cents, bool) or not isinstance(cents, int) or not 0 < cents <= MAX_CENTS:
            raise ValueError(f"Montant invalide pour {cat}")
        budgets[cat] = cents
    repo.set_kv(KEY, {"categories": budgets})
    return budgets


def pace(budget: int, spent: int, today: date, month: str) -> dict:
    """Où en est une catégorie : rythme attendu au jour J (prorata), état."""
    y, m = map(int, month.split("-"))
    days = calendar.monthrange(y, m)[1]
    if month < today.strftime("%Y-%m"):
        day = days
    elif month > today.strftime("%Y-%m"):
        day = 0
    else:
        day = today.day
    expected = round(budget * day / days)
    if spent > budget:
        state = "over_budget"
    elif spent > expected * 1.1 and spent - expected >= 1000:
        state = "ahead_of_pace"
    else:
        state = "on_track"
    return {"expected_by_today_cents": expected, "remaining_cents": budget - spent, "state": state,
            "day": day, "days_in_month": days}
