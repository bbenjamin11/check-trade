"""Classement par marchand (règle → reclassement de toutes les lignes), partagé par l'API web et le MCP."""

from __future__ import annotations

from collections import Counter

import parser as tx
from db.repository import Repository, row_to_record


def simulate(repo: Repository, updates: list[tuple[str, str]]) -> tuple[list[list[str]], dict[str, Counter]]:
    """Lignes après application des règles `updates` (marchand, catégorie), SANS rien écrire.
    Renvoie (lignes, {marchand en majuscules: Counter(ancienne catégorie → nb de lignes qui changent)})."""
    rules = repo.merchant_rules()
    for merchant, category in updates:
        rules[merchant.strip().upper()] = category
    before = [row for acc in repo.account_codes() for row in repo.load_rows(acc)]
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
    rules = repo.merchant_rules()
    n = 0
    for acc in repo.account_codes():
        rows = tx.recategorize_rows(repo.load_rows(acc), user_known_merchants=rules)
        n += repo.save_rows(rows, source="recategorize", account=acc)["updated"]
    return n


def refresh(repo: Repository) -> int:
    """Règles actuelles + paiements refusés + paires annulées (par compte ; un statut posé reste).
    Renvoie les lignes modifiées."""
    rules = repo.merchant_rules()
    n = 0
    for acc in repo.account_codes():
        rows = repo.load_rows(acc)
        if not rows:
            continue
        rows = tx.recategorize_rows(rows, user_known_merchants=rules)
        rows, _ = tx.flag_failed_payments(rows)
        rows, _ = tx.detect_and_flag_cancellations(rows)
        n += repo.save_rows(rows, source="recategorize", account=acc)["updated"]
    return n


def all_records(repo: Repository) -> list[dict]:
    """Toutes les opérations de tous les comptes (format row_to_record + `account`)."""
    out = []
    for acc in repo.account_codes():
        for row in repo.load_rows(acc):
            rec = row_to_record(row)
            rec["account"] = acc
            out.append(rec)
    out.sort(key=lambda r: (r["date"], r["id"]))
    return out
