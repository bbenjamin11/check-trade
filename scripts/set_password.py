#!/usr/bin/env python3
"""
Définit (ou change) l'identifiant et le mot de passe du site.

Sur le VPS :
    cd /opt/check-trade
    docker compose exec app python scripts/set_password.py

Le mot de passe est demandé au clavier, stocké haché (scrypt) dans la base.
Le changer déconnecte toutes les sessions ouvertes.
"""

from __future__ import annotations

import getpass
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from db.connection import connect  # noqa: E402
from db.repository import Repository  # noqa: E402
from services.auth_service import AuthService  # noqa: E402

MIN_LENGTH = 10


def main() -> int:
    conn = connect()
    repo = Repository(conn)
    current, _ = AuthService.credentials(repo)
    username = input(f"Identifiant [{current or 'benjamin'}] : ").strip() or current or "benjamin"
    pwd = getpass.getpass("Nouveau mot de passe : ")
    if len(pwd) < MIN_LENGTH:
        print(f"❌ {MIN_LENGTH} caractères minimum.", file=sys.stderr)
        return 1
    if getpass.getpass("Confirmer : ") != pwd:
        print("❌ Les deux saisies diffèrent.", file=sys.stderr)
        return 1
    AuthService.set_credentials(repo, username, pwd)
    conn.close()
    print(f"✅ Compte « {username} » enregistré. Connecte-toi sur le site.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
