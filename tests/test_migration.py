import json

import pytest

from scripts.migrate_csv_to_sqlite import MigrationError, encrypt_legacy, find_user_dir, migrate

CSV = (
    "DATE;TYPE;MONEY IN;MONEY OUT;BALANCE;DESCRIPTION;MERCHANT;CATEGORY;TR_ID;STATUS\n"
    "5 Jan 2026;Card;;€1,234.56;€10.00;AMAZON;Amazon;🛍️ Amazon / E-commerce;t1;\n"
    "6 Jan 2026;Deposit;€2000,00;;;VIREMENT;Virement;🏦 Banque / Finance / Investissement;;interne\n"
    "7 Feb 2025;Card;;€3,00;;BOULANGERIE;Boulangerie;❓ Divers;t2;annulee\n"
)


@pytest.fixture
def user_dir(tmp_path):
    d = tmp_path / "data" / "users" / "ben"
    d.mkdir(parents=True)
    (d / "Releve.csv").write_bytes(encrypt_legacy(CSV, "1234"))
    (d / "known_merchants.json").write_text(json.dumps({"AMAZON": "💻 High-Tech"}))
    (d / "last_tr_sync.json").write_text(json.dumps({"last_event_iso": "2026-01-06T10:00:00"}))
    (d / "tr_balance.json").write_text(json.dumps({"amount": "42.0", "currency": "EUR"}))
    return d


def test_find_user_dir(user_dir):
    assert find_user_dir(user_dir.parent.parent, None) == user_dir


def test_wrong_pin(user_dir, repo):
    with pytest.raises(MigrationError, match="PIN"):
        migrate(user_dir, "0000", repo, out=lambda *a: None)


def test_dry_run_writes_nothing(user_dir, repo):
    migrate(user_dir, "1234", repo, dry_run=True, out=lambda *a: None)
    assert repo.count() == 0


def test_migration(user_dir, repo):
    migrate(user_dir, "1234", repo, out=lambda *a: None)
    rows = repo.load_rows()
    assert len(rows) == 3
    assert rows[1][3] == "€1234,56" and rows[1][4] == "€10,00"
    assert rows[2][9] == "interne"
    amounts = [r[0] for r in repo.conn.execute("SELECT amount_cents FROM transactions ORDER BY date")]
    assert amounts == [-300, -123456, 200000]
    assert repo.merchant_rules() == {"AMAZON": "💻 High-Tech"}
    assert repo.last_tr_sync() == "2026-01-06T10:00:00"
    assert repo.tr_balance()["amount"] == "42.0"


def test_refuses_when_db_not_empty(user_dir, repo):
    migrate(user_dir, "1234", repo, out=lambda *a: None)
    with pytest.raises(MigrationError, match="déjà"):
        migrate(user_dir, "1234", repo, out=lambda *a: None)
    migrate(user_dir, "1234", repo, force=True, out=lambda *a: None)
    assert repo.count() == 3
