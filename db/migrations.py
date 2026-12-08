"""
Migrations du schéma, suivies par PRAGMA user_version.

Règle : on AJOUTE une migration à la fin de MIGRATIONS ; on ne modifie jamais une
migration déjà livrée (la base de prod l'a déjà appliquée).
Montants en centimes (entiers), dates ISO 'YYYY-MM-DD'.
"""

from __future__ import annotations

import sqlite3

MIGRATIONS: list[str] = [
    # 1 — schéma initial (remplace data/users/<user>/Releve.csv chiffré)
    """
    CREATE TABLE accounts (
        id       INTEGER PRIMARY KEY,
        code     TEXT NOT NULL UNIQUE,
        label    TEXT NOT NULL,
        currency TEXT NOT NULL DEFAULT 'EUR'
    );
    INSERT INTO accounts (code, label) VALUES ('tr', 'Trade Republic');

    CREATE TABLE transactions (
        id            INTEGER PRIMARY KEY,
        account_id    INTEGER NOT NULL REFERENCES accounts(id),
        date          TEXT NOT NULL,
        type          TEXT NOT NULL DEFAULT '',
        amount_cents  INTEGER NOT NULL,          -- négatif = sortie
        balance_cents INTEGER,                   -- NULL = solde inconnu
        description   TEXT NOT NULL DEFAULT '',
        merchant      TEXT NOT NULL DEFAULT '',
        category      TEXT NOT NULL DEFAULT '',
        status        TEXT NOT NULL DEFAULT '',  -- '' | active | annulee | interne
        external_id   TEXT,                      -- TR_ID ; NULL si inconnu (PDF, manuel)
        source        TEXT NOT NULL DEFAULT '',  -- tr_sync | pdf | manual | migration
        note          TEXT NOT NULL DEFAULT '',
        imported_at   TEXT NOT NULL DEFAULT (datetime('now')),
        UNIQUE (account_id, external_id)
    );
    CREATE INDEX tx_date     ON transactions(date);
    CREATE INDEX tx_category ON transactions(category);
    CREATE INDEX tx_merchant ON transactions(merchant);

    -- Mes règles marchand -> catégorie (prioritaires sur data/cathegorie.json)
    CREATE TABLE merchant_rules (
        pattern    TEXT PRIMARY KEY,             -- marchand en MAJUSCULES
        category   TEXT NOT NULL,
        source     TEXT NOT NULL DEFAULT 'manual',
        updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE kv (
        key        TEXT PRIMARY KEY,
        value      TEXT NOT NULL,
        updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE imports (
        id           INTEGER PRIMARY KEY,
        source       TEXT NOT NULL,
        at           TEXT NOT NULL DEFAULT (datetime('now')),
        rows_added   INTEGER NOT NULL DEFAULT 0,
        rows_skipped INTEGER NOT NULL DEFAULT 0,
        detail       TEXT NOT NULL DEFAULT ''
    );

    CREATE VIEW v_transactions AS
    SELECT t.*, a.code AS account, substr(t.date, 1, 7) AS month,
           t.amount_cents / 100.0 AS amount_eur
    FROM transactions t JOIN accounts a ON a.id = t.account_id;

    -- Dépenses réelles : sorties, hors annulées / internes / virements internes
    CREATE VIEW v_expenses AS
    SELECT * FROM v_transactions
    WHERE amount_cents < 0
      AND status NOT IN ('annulee', 'interne')
      AND category NOT LIKE '%Virement interne%';

    CREATE VIEW v_monthly_by_category AS
    SELECT month, category, -SUM(amount_cents) / 100.0 AS total_eur, COUNT(*) AS n
    FROM v_expenses GROUP BY month, category;
    """,
    # 2 — connecteur IA (MCP) : clients OAuth, autorisations, codes, jetons (hachés), journal
    """
    CREATE TABLE mcp_clients (
        id            INTEGER PRIMARY KEY,
        client_id     TEXT NOT NULL UNIQUE,
        secret_hash   TEXT,                      -- NULL = client public (PKCE seul)
        auth_method   TEXT NOT NULL,
        name          TEXT NOT NULL,
        redirect_uris TEXT NOT NULL,             -- JSON
        created_at    TEXT NOT NULL,
        last_used_at  TEXT
    );

    CREATE TABLE mcp_grants (
        id             INTEGER PRIMARY KEY,
        client_id      INTEGER NOT NULL REFERENCES mcp_clients(id) ON DELETE CASCADE,
        created_at     TEXT NOT NULL,
        last_used_at   TEXT,
        revoked_at     TEXT,
        revoked_reason TEXT
    );

    CREATE TABLE mcp_auth_codes (
        code_hash      TEXT PRIMARY KEY,
        grant_id       INTEGER NOT NULL REFERENCES mcp_grants(id) ON DELETE CASCADE,
        redirect_uri   TEXT NOT NULL,
        code_challenge TEXT NOT NULL,
        expires_at     TEXT NOT NULL,
        used_at        TEXT
    );

    CREATE TABLE mcp_tokens (
        id         INTEGER PRIMARY KEY,
        grant_id   INTEGER NOT NULL REFERENCES mcp_grants(id) ON DELETE CASCADE,
        kind       TEXT NOT NULL,                -- access | refresh
        token_hash TEXT NOT NULL UNIQUE,
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        revoked_at TEXT
    );

    -- Chaque appel d'outil (sans la réponse) ; les écritures notent les lignes touchées.
    CREATE TABLE mcp_audit (
        id          INTEGER PRIMARY KEY,
        created_at  TEXT NOT NULL DEFAULT (datetime('now')),
        grant_id    INTEGER,
        tool        TEXT NOT NULL,
        args        TEXT NOT NULL DEFAULT '',
        status      TEXT NOT NULL,               -- ok | error | denied | limited
        duration_ms INTEGER NOT NULL DEFAULT 0,
        detail      TEXT NOT NULL DEFAULT ''
    );
    CREATE INDEX mcp_audit_at ON mcp_audit(created_at);
    """,
    # 3 — compte Belfius (relevés PDF lus par Claude via MCP), lien ligne -> import pour l'annuler en bloc
    """
    INSERT OR IGNORE INTO accounts (code, label) VALUES ('belfius', 'Belfius');
    ALTER TABLE transactions ADD COLUMN import_id INTEGER REFERENCES imports(id);
    CREATE INDEX tx_import ON transactions(import_id);
    ALTER TABLE imports ADD COLUMN account_id INTEGER REFERENCES accounts(id);
    ALTER TABLE imports ADD COLUMN undone_at TEXT;
    """,
    # 4 — notifications push : appareils abonnés, journal (une alerte n'est envoyée qu'une fois)
    """
    CREATE TABLE push_subscriptions (
        id          INTEGER PRIMARY KEY,
        endpoint    TEXT NOT NULL UNIQUE,
        p256dh      TEXT NOT NULL,
        auth        TEXT NOT NULL,
        device      TEXT NOT NULL DEFAULT '',
        created_at  TEXT NOT NULL DEFAULT (datetime('now')),
        last_ok_at  TEXT,
        failures    INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE notifications_log (
        id          INTEGER PRIMARY KEY,
        kind        TEXT NOT NULL,
        key         TEXT NOT NULL,
        title       TEXT NOT NULL DEFAULT '',
        created_at  TEXT NOT NULL DEFAULT (datetime('now')),
        sent        INTEGER NOT NULL DEFAULT 0,
        UNIQUE (kind, key)
    );
    """,
]


def migrate(conn: sqlite3.Connection) -> int:
    """Applique les migrations manquantes. Retourne la version finale."""
    version = conn.execute("PRAGMA user_version").fetchone()[0]
    for i, sql in enumerate(MIGRATIONS[version:], start=version + 1):
        with conn:
            conn.executescript(f"BEGIN;\n{sql}\nPRAGMA user_version = {i};\nCOMMIT;")
    return len(MIGRATIONS)
