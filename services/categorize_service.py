"""Classement par marchand (règle → reclassement de toutes les lignes), partagé par l'API web et le MCP."""

from __future__ import annotations

from collections import Counter

import parser as tx
from db.repository import Repository


def simulate(repo: Repository, updates: list[tuple[str, str]]) -> tuple[list[list[str]], dict[str, Counter]]:
    """Lignes après application des règles `updates` (marchand, catégorie), SANS rien écrire.
    Renvoie (lignes, {marchand en majuscules: Counter(ancienne catégorie → nb de lignes qui changent)})."""
    rules = repo.merchant_rules()
    for merchant, category in updates:
        rules[merchant.strip().upper()] = category
    before = repo.load_rows()
    old = {r[10]: r[7] for r in before}
    after = tx.recategorize_rows(before, user_known_merchants=rules)
    changes: dict[str, Counter] = {}
    for r in after:
        if old.get(r[10]) != r[7]:
            changes.setdefault(r[6].strip().upper(), Counter())[old.get(r[10]) or ""] += 1
    return after, changes


def apply(repo: Repository, updates: list[tuple[str, str]], source: str = "manual") -> int:
    """Enregistre les règles et reclasse. Renvoie le nombre de lignes mises à jour."""
    for merchant, category in updates:
        repo.set_merchant_rule(merchant, category, source=source)
    rows = tx.recategorize_rows(repo.load_rows(), user_known_merchants=repo.merchant_rules())
    return repo.save_rows(rows, source="recategorize")["updated"]
