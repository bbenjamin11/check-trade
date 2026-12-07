"""
Connexion SQLite.

- Fichier : variable CHECKTRADE_DB, sinon data/check-trade.db.
- Une connexion par requête Flask (flask.g), fermée en fin de requête : sûr avec les threads
  gunicorn. Mode WAL : lectures pendant une écriture.
- Les migrations sont appliquées à l'ouverture (idempotent, rapide).
"""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def db_path() -> Path:
    return Path(os.getenv("CHECKTRADE_DB") or ROOT / "data" / "check-trade.db")


def connect(path: Path | str | None = None) -> sqlite3.Connection:
    from db.migrations import migrate

    p = Path(path) if path else db_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(p, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=10000")
    migrate(conn)
    return conn


def get_db() -> sqlite3.Connection:
    """Connexion de la requête Flask en cours."""
    from flask import g

    if "db" not in g:
        g.db = connect()
    return g.db


def close_db(_exc=None) -> None:
    from flask import g

    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_app(app) -> None:
    app.teardown_appcontext(close_db)
    connect().close()  # crée / migre la base au démarrage
