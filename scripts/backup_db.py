#!/usr/bin/env python3
"""
Copie cohérente de la base (API backup de SQLite, sûre pendant que l'appli tourne)
dans data/backups/check-trade-AAAAMMJJ-HHMMSS.db. Garde les KEEP plus récentes.

    docker compose exec -T app python scripts/backup_db.py

Lancé par le déploiement avant chaque redémarrage. Ces copies restent sur le VPS :
la sauvegarde chiffrée hors VPS est une autre étape (TODO phase 7).
"""

from __future__ import annotations

import sqlite3
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from db.connection import db_path  # noqa: E402

KEEP = 10


def backup(src: Path, dest_dir: Path, keep: int = KEEP) -> Path | None:
    if not src.is_file():
        print(f"Pas de base à sauvegarder ({src}).")
        return None
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / f"check-trade-{datetime.now():%Y%m%d-%H%M%S}.db"
    s, d = sqlite3.connect(src), sqlite3.connect(dest)
    try:
        s.backup(d)
    finally:
        s.close()
        d.close()
    for old in sorted(dest_dir.glob("check-trade-*.db"))[:-keep]:
        old.unlink()
    print(f"Sauvegarde : {dest}")
    return dest


if __name__ == "__main__":
    p = db_path()
    backup(p, p.parent / "backups")
