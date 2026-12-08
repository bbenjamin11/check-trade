"""
Requêtes sur la base.

Le reste de l'appli manipule des « lignes » au format parser.COLNAMES (le format du CSV
renvoyé au navigateur). Ce module fait la conversion ligne <-> enregistrement SQLite :
dates ISO, montants en centimes (négatif = sortie), TR_ID -> external_id, ID = clé primaire.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone

from parser import (
    cents_to_eur,
    eur_to_cents,
    format_row_date,
    normalize_row_width,
    parse_row_date,
)

DEFAULT_ACCOUNT = "tr"


class RowError(ValueError):
    """Ligne impossible à enregistrer (date illisible…)."""


# ---------------------------------------------------------------- conversions

def row_to_record(row: list[str]) -> dict:
    r = normalize_row_width(row)
    d = parse_row_date(r[0])
    if d is None:
        raise RowError(f"date illisible : {r[0]!r} ({r[5][:40]!r})")
    amount = eur_to_cents(r[2]) - eur_to_cents(r[3])
    return {
        "id": int(r[10]) if r[10].strip().isdigit() else None,
        "date": d.isoformat(),
        "type": r[1].strip(),
        "amount_cents": amount,
        "balance_cents": eur_to_cents(r[4]) if r[4].strip() else None,
        "description": r[5].strip(),
        "merchant": r[6].strip(),
        "category": r[7].strip(),
        "external_id": r[8].strip() or None,
        "status": r[9].strip(),
    }


def record_to_row(rec) -> list[str]:
    d = parse_row_date(rec["date"])
    amount = int(rec["amount_cents"])
    return [
        format_row_date(d) if d else rec["date"],
        rec["type"] or "",
        cents_to_eur(amount) if amount > 0 else "",
        cents_to_eur(amount) if amount < 0 else "",
        cents_to_eur(rec["balance_cents"]) if rec["balance_cents"] is not None else "",
        rec["description"] or "",
        rec["merchant"] or "",
        rec["category"] or "",
        rec["external_id"] or "",
        rec["status"] or "",
        str(rec["id"]),
    ]


_FIELDS = ("date", "type", "amount_cents", "balance_cents", "description",
           "merchant", "category", "external_id", "status")


# ---------------------------------------------------------------- dépôt

class Repository:
    def __init__(self, conn: sqlite3.Connection):
        self.conn = conn

    def account_id(self, code: str = DEFAULT_ACCOUNT) -> int:
        row = self.conn.execute("SELECT id FROM accounts WHERE code = ?", (code,)).fetchone()
        if row is None:
            raise KeyError(f"compte inconnu : {code}")
        return row["id"]

    def accounts(self) -> list[dict]:
        """Comptes qui ont au moins une opération (TR toujours en premier)."""
        return [dict(r) for r in self.conn.execute(
            """SELECT a.code, a.label, COUNT(t.id) AS n FROM accounts a
               JOIN transactions t ON t.account_id = a.id GROUP BY a.id ORDER BY a.id""")]

    def account_of(self, tx_id: int) -> str | None:
        row = self.conn.execute(
            "SELECT a.code FROM transactions t JOIN accounts a ON a.id = t.account_id WHERE t.id = ?",
            (tx_id,)).fetchone()
        return row["code"] if row else None

    def account_codes(self) -> list[str]:
        return [a["code"] for a in self.accounts()] or [DEFAULT_ACCOUNT]

    # ---- transactions

    def load_rows(self, account: str = DEFAULT_ACCOUNT) -> list[list[str]]:
        cur = self.conn.execute(
            "SELECT * FROM transactions WHERE account_id = ? ORDER BY date, id",
            (self.account_id(account),),
        )
        return [record_to_row(r) for r in cur]

    def count(self) -> int:
        return self.conn.execute("SELECT COUNT(*) FROM transactions").fetchone()[0]

    def save_rows(
        self,
        rows: list[list[str]],
        *,
        source: str,
        account: str = DEFAULT_ACCOUNT,
        allow_delete: bool = False,
    ) -> dict[str, int]:
        """
        Enregistre l'état voulu des lignes d'un compte, en une transaction :
        - ligne avec ID -> mise à jour si elle a changé ;
        - ligne sans ID -> insertion (ignorée si son TR_ID existe déjà) ;
        - ID en base absent de `rows` -> supprimé SEULEMENT si allow_delete (sinon gardé).
        """
        acc = self.account_id(account)
        existing = {
            r["id"]: r
            for r in self.conn.execute("SELECT * FROM transactions WHERE account_id = ?", (acc,))
        }
        records = [row_to_record(r) for r in rows]  # lève RowError avant toute écriture
        stats = {"inserted": 0, "updated": 0, "deleted": 0, "unchanged": 0, "conflicts": 0}
        seen: set[int] = set()
        with self.conn:
            for rec in records:
                rid = rec["id"]
                if rid is not None and rid in existing:
                    seen.add(rid)
                    old = existing[rid]
                    if all(old[f] == rec[f] for f in _FIELDS):
                        stats["unchanged"] += 1
                        continue
                    self.conn.execute(
                        f"UPDATE transactions SET {', '.join(f + ' = ?' for f in _FIELDS)} "
                        "WHERE id = ?",
                        [rec[f] for f in _FIELDS] + [rid],
                    )
                    stats["updated"] += 1
                    continue
                cur = self.conn.execute(
                    f"INSERT OR IGNORE INTO transactions (account_id, source, {', '.join(_FIELDS)}) "
                    f"VALUES (?, ?, {', '.join('?' for _ in _FIELDS)})",
                    [acc, source] + [rec[f] for f in _FIELDS],
                )
                stats["inserted" if cur.rowcount else "conflicts"] += 1
            if allow_delete:
                gone = [i for i in existing if i not in seen]
                self.conn.executemany("DELETE FROM transactions WHERE id = ?", [(i,) for i in gone])
                stats["deleted"] = len(gone)
        return stats

    # ---- règles marchand -> catégorie

    def merchant_rules(self) -> dict[str, str]:
        return {r["pattern"]: r["category"]
                for r in self.conn.execute("SELECT pattern, category FROM merchant_rules")}

    def set_merchant_rule(self, merchant: str, category: str, source: str = "manual") -> None:
        key = merchant.strip().upper()
        if not key:
            raise ValueError("Marchand vide")
        with self.conn:
            self.conn.execute(
                "INSERT INTO merchant_rules (pattern, category, source) VALUES (?, ?, ?) "
                "ON CONFLICT(pattern) DO UPDATE SET category = excluded.category, "
                "source = excluded.source, updated_at = datetime('now')",
                (key, category, source),
            )

    # ---- clé / valeur

    def get_kv(self, key: str, default=None):
        row = self.conn.execute("SELECT value FROM kv WHERE key = ?", (key,)).fetchone()
        return json.loads(row["value"]) if row else default

    def set_kv(self, key: str, value) -> None:
        with self.conn:
            self.conn.execute(
                "INSERT INTO kv (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE "
                "SET value = excluded.value, updated_at = datetime('now')",
                (key, json.dumps(value, ensure_ascii=False)),
            )

    # ---- import par lot (relevé lu par Claude), annulable en bloc

    def import_records(self, account: str, records: list[dict], *, source: str, detail: str = "",
                       skipped: int = 0) -> int:
        """Insère des opérations nouvelles d'un relevé (date ISO, amount_cents, balance_cents,
        description, type, status, note) en une transaction. Renvoie l'id de l'import."""
        acc = self.account_id(account)
        with self.conn:
            cur = self.conn.execute(
                "INSERT INTO imports (source, rows_added, rows_skipped, detail, account_id) VALUES (?, ?, ?, ?, ?)",
                (source, len(records), skipped, detail, acc))
            import_id = cur.lastrowid
            self.conn.executemany(
                """INSERT INTO transactions (account_id, source, import_id, date, type, amount_cents,
                   balance_cents, description, status, note) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                [(acc, source, import_id, r["date"], r.get("type", ""), r["amount_cents"], r.get("balance_cents"),
                  r["description"], r.get("status", ""), r.get("note", "")) for r in records])
        return import_id

    def list_imports(self, limit: int = 10) -> list[dict]:
        return [dict(r) for r in self.conn.execute(
            """SELECT i.id, i.source, i.at, i.rows_added, i.rows_skipped, i.detail, i.undone_at, a.label AS account,
                      (SELECT COUNT(*) FROM transactions t WHERE t.import_id = i.id) AS rows_left
               FROM imports i LEFT JOIN accounts a ON a.id = i.account_id
               WHERE i.account_id IS NOT NULL ORDER BY i.id DESC LIMIT ?""", (limit,))]

    def undo_import(self, import_id: int) -> int | None:
        """Supprime les lignes d'un import par lot. None si l'import n'existe pas ou est déjà annulé."""
        row = self.conn.execute("SELECT undone_at, account_id FROM imports WHERE id = ?", (import_id,)).fetchone()
        if row is None or row["undone_at"] or row["account_id"] is None:
            return None
        with self.conn:
            n = self.conn.execute("DELETE FROM transactions WHERE import_id = ?", (import_id,)).rowcount
            self.conn.execute("UPDATE imports SET undone_at = datetime('now') WHERE id = ?", (import_id,))
        return n

    # ---- historique des imports

    def log_import(self, source: str, added: int, skipped: int, detail: str = "") -> None:
        with self.conn:
            self.conn.execute(
                "INSERT INTO imports (source, rows_added, rows_skipped, detail) VALUES (?, ?, ?, ?)",
                (source, added, skipped, detail),
            )

    # ---- état Trade Republic

    def last_tr_sync(self) -> str | None:
        data = self.get_kv("tr.last_sync") or {}
        return data.get("last_event_iso") or None

    def save_last_tr_sync(self, last_event_iso: str) -> None:
        self.set_kv("tr.last_sync", {
            "last_event_iso": last_event_iso,
            "last_sync_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        })

    def tr_balance(self) -> dict | None:
        return self.get_kv("tr.balance")

    def save_tr_balance(self, amount: str, currency: str) -> None:
        self.set_kv("tr.balance", {
            "amount": amount,
            "currency": currency,
            "updated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        })
