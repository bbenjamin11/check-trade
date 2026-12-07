#!/usr/bin/env python3
"""
Migration UNIQUE : ancien Releve.csv chiffré (PIN) -> base SQLite.

Sur le VPS :
    cd /opt/check-trade
    docker compose exec app python scripts/migrate_csv_to_sqlite.py --dry-run   # contrôle, n'écrit rien
    docker compose exec app python scripts/migrate_csv_to_sqlite.py             # migration

Le PIN est demandé au clavier (jamais en argument, jamais journalisé). Le script :
  1. déchiffre data/users/<user>/Releve.csv (format CTENC1 : PBKDF2-SHA256 + Fernet) ;
  2. vérifie que chaque ligne est convertible (date, montants) ;
  3. importe les lignes, mes règles marchand (known_merchants.json), la date de dernière
     synchro TR et le solde TR ;
  4. relit la base et compare : nombre de lignes, total des entrées, total des sorties.
     Écart -> les lignes importées sont retirées et le script s'arrête en erreur.
Les fichiers d'origine ne sont ni modifiés ni supprimés.
"""

from __future__ import annotations

import argparse
import base64
import getpass
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from db.connection import connect, db_path  # noqa: E402
from db.repository import Repository, RowError, row_to_record  # noqa: E402
from parser import eur_to_cents, read_csv_text  # noqa: E402

ENC_MAGIC = b"CTENC1\n"
PBKDF2_ITERS = 390_000


class MigrationError(RuntimeError):
    pass


# ---------------------------------------------------------------- déchiffrement (ancien format)

def decrypt_legacy(blob: bytes, pin: str) -> str:
    """Déchiffre un Releve.csv de l'ancienne version (ou le renvoie tel quel s'il est en clair)."""
    if not blob.startswith(ENC_MAGIC):
        return blob.decode("utf-8-sig")
    from cryptography.fernet import Fernet, InvalidToken
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

    parts = blob.split(b"\n", 2)
    if len(parts) < 3:
        raise MigrationError("Format chiffré invalide.")
    salt = base64.urlsafe_b64decode(parts[1])
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=PBKDF2_ITERS)
    key = base64.urlsafe_b64encode(kdf.derive(pin.encode("utf-8")))
    try:
        return Fernet(key).decrypt(parts[2]).decode("utf-8-sig")
    except InvalidToken:
        raise MigrationError("PIN incorrect.") from None


def encrypt_legacy(text: str, pin: str) -> bytes:
    """Inverse de decrypt_legacy (sert aux tests)."""
    import os

    from cryptography.fernet import Fernet
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

    salt = os.urandom(16)
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=PBKDF2_ITERS)
    key = base64.urlsafe_b64encode(kdf.derive(pin.encode("utf-8")))
    return ENC_MAGIC + base64.urlsafe_b64encode(salt) + b"\n" + Fernet(key).encrypt(text.encode())


# ---------------------------------------------------------------- contrôles

def totals(rows: list[list[str]]) -> dict:
    t = {"lignes": len(rows), "entrees_cents": 0, "sorties_cents": 0, "tr_id": 0}
    for r in rows:
        t["entrees_cents"] += eur_to_cents(r[2])
        t["sorties_cents"] += eur_to_cents(r[3])
        t["tr_id"] += bool(r[8].strip())
    return t


def _eur(c: int) -> str:
    return f"{c / 100:,.2f} €".replace(",", " ")


def analyse(rows: list[list[str]]) -> tuple[list[str], list[str]]:
    """Retourne (erreurs bloquantes, avertissements)."""
    errors, warnings = [], []
    for i, r in enumerate(rows, start=2):  # ligne 1 = en-tête
        try:
            row_to_record(r)
        except RowError as e:
            errors.append(f"ligne {i} : {e}")
        if r[2].strip() and r[3].strip():
            warnings.append(f"ligne {i} : entrée ET sortie renseignées, seul le net est gardé "
                            f"({r[0]} {r[5][:40]!r})")
    dup = [k for k, n in Counter(r[8].strip() for r in rows if r[8].strip()).items() if n > 1]
    if dup:
        warnings.append(f"{len(dup)} TR_ID en double dans le CSV : un seul exemplaire sera gardé "
                        f"(ex. {dup[0]!r})")
    return errors, warnings


def report(rows: list[list[str]]) -> None:
    t = totals(rows)
    print(f"  lignes          : {t['lignes']}")
    print(f"  avec TR_ID      : {t['tr_id']}")
    print(f"  total entrées   : {_eur(t['entrees_cents'])}")
    print(f"  total sorties   : {_eur(t['sorties_cents'])}")
    by_year: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0])
    for r in rows:
        y = r[0].strip().split()[-1] if r[0].strip() else "?"
        by_year[y][0] += 1
        by_year[y][1] += eur_to_cents(r[2])
        by_year[y][2] += eur_to_cents(r[3])
    for y in sorted(by_year):
        n, i, o = by_year[y]
        print(f"    {y} : {n:5d} lignes, entrées {_eur(i):>14}, sorties {_eur(o):>14}")


# ---------------------------------------------------------------- migration

def find_user_dir(data_dir: Path, user: str | None) -> Path:
    users = data_dir / "users"
    if user:
        d = users / user
        if not (d / "Releve.csv").is_file():
            raise MigrationError(f"Pas de Releve.csv dans {d}")
        return d
    found = sorted(p.parent for p in users.glob("*/Releve.csv"))
    if not found:
        raise MigrationError(f"Aucun data/users/*/Releve.csv trouvé dans {data_dir}")
    if len(found) > 1:
        names = ", ".join(p.name for p in found)
        raise MigrationError(f"Plusieurs utilisateurs ({names}) : précise --user")
    return found[0]


def _read_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def migrate(
    user_dir: Path,
    pin: str,
    repo: Repository,
    *,
    dry_run: bool = False,
    force: bool = False,
    out=print,
) -> dict:
    text = decrypt_legacy((user_dir / "Releve.csv").read_bytes(), pin)
    rows = read_csv_text(text)
    for r in rows:
        r[10] = ""  # pas d'ID : tout est inséré
    out(f"CSV déchiffré ({user_dir.name}) :")
    report(rows)

    errors, warnings = analyse(rows)
    for w in warnings[:20]:
        out(f"  ⚠ {w}")
    if errors:
        for e in errors[:20]:
            out(f"  ✗ {e}")
        raise MigrationError(f"{len(errors)} ligne(s) inconvertible(s) : rien n'a été écrit.")
    if dry_run:
        out("Contrôle OK (--dry-run : rien n'a été écrit).")
        return totals(rows)

    if repo.count() and not force:
        raise MigrationError(f"La base contient déjà {repo.count()} transaction(s). "
                             "--force pour les remplacer.")
    with repo.conn:
        repo.conn.execute("DELETE FROM transactions")

    stats = repo.save_rows(rows, source="migration")
    after = repo.load_rows()
    expected, got = totals(rows), totals(after)
    expected_lines = expected["lignes"] - stats["conflicts"]
    if got["lignes"] != expected_lines or got["entrees_cents"] - got["sorties_cents"] != \
            expected["entrees_cents"] - expected["sorties_cents"] - _conflict_net(rows, after):
        with repo.conn:
            repo.conn.execute("DELETE FROM transactions")
        raise MigrationError(f"Contrôle KO (attendu {expected_lines} lignes, obtenu "
                             f"{got['lignes']}) : import annulé.")

    rules = _read_json(user_dir / "known_merchants.json") or {}
    for merchant, category in rules.items():
        if isinstance(merchant, str) and isinstance(category, str) and merchant.strip():
            repo.set_merchant_rule(merchant, category, source="migration")
    sync = _read_json(user_dir / "last_tr_sync.json") or {}
    if sync.get("last_event_iso"):
        repo.set_kv("tr.last_sync", sync)
    bal = _read_json(user_dir / "tr_balance.json") or {}
    if bal.get("amount"):
        repo.set_kv("tr.balance", bal)
    repo.log_import("migration", stats["inserted"], stats["conflicts"], f"depuis {user_dir.name}")

    out("Base SQLite après import :")
    report(after)
    out(f"✅ Migration OK : {stats['inserted']} transactions, {len(rules)} règle(s) marchand.")
    return got


def _conflict_net(rows: list[list[str]], after: list[list[str]]) -> int:
    """Net (entrées - sorties) des lignes ignorées car TR_ID en double."""
    kept_ids = Counter(r[8].strip() for r in after if r[8].strip())
    net = 0
    seen: Counter = Counter()
    for r in rows:
        tid = r[8].strip()
        if not tid:
            continue
        seen[tid] += 1
        if seen[tid] > kept_ids.get(tid, 0):
            net += eur_to_cents(r[2]) - eur_to_cents(r[3])
    return net


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--user", help="dossier data/users/<user> (auto s'il n'y en a qu'un)")
    ap.add_argument("--data-dir", default=str(ROOT / "data"))
    ap.add_argument("--db", default=None, help=f"base cible (défaut : {db_path()})")
    ap.add_argument("--dry-run", action="store_true", help="contrôler sans rien écrire")
    ap.add_argument("--force", action="store_true", help="remplacer les transactions déjà en base")
    args = ap.parse_args()

    try:
        user_dir = find_user_dir(Path(args.data_dir), args.user)
        pin = getpass.getpass(f"PIN de l'ancien Check Trade ({user_dir.name}) : ")
        conn = connect(args.db)
        try:
            migrate(user_dir, pin, Repository(conn), dry_run=args.dry_run, force=args.force)
        finally:
            conn.close()
    except MigrationError as e:
        print(f"❌ {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
