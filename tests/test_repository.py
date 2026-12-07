import pytest

from db.repository import RowError


def _row(date="5 Jan 2026", out="€5,00", desc="X", trid="", status="", rid=""):
    return [date, "Card", "", out, "", desc, "X", "❓ Divers", trid, status, rid]


def test_roundtrip(repo):
    repo.save_rows([_row(trid="t1"), ["6 Jan 2026", "Deposit", "€100,00", "", "€105,00", "D", "", "", "", "", ""]],
                   source="test")
    rows = repo.load_rows()
    assert [r[0] for r in rows] == ["5 Jan 2026", "6 Jan 2026"]
    assert rows[0][3] == "€5,00" and rows[0][8] == "t1" and rows[0][10].isdigit()
    assert rows[1][2] == "€100,00" and rows[1][4] == "€105,00"
    rec = repo.conn.execute("SELECT amount_cents FROM transactions WHERE external_id='t1'").fetchone()
    assert rec[0] == -500


def test_update_insert_and_no_implicit_delete(repo):
    repo.save_rows([_row(trid="t1"), _row(trid="t2")], source="test")
    rows = repo.load_rows()
    rows[0][9] = "annulee"
    stats = repo.save_rows([rows[0], _row(trid="t3")], source="test")
    assert (stats["updated"], stats["inserted"], stats["deleted"]) == (1, 1, 0)
    assert repo.count() == 3
    stats = repo.save_rows(repo.load_rows()[:1], source="test", allow_delete=True)
    assert stats["deleted"] == 2 and repo.count() == 1


def test_duplicate_tr_id_is_ignored(repo):
    stats = repo.save_rows([_row(trid="t1"), _row(trid="t1", out="€6,00")], source="test")
    assert stats["conflicts"] == 1 and repo.count() == 1


def test_bad_date_writes_nothing(repo):
    with pytest.raises(RowError):
        repo.save_rows([_row(), _row(date="n'importe quoi")], source="test")
    assert repo.count() == 0


def test_kv_and_rules(repo):
    repo.set_kv("x", {"a": 1})
    assert repo.get_kv("x") == {"a": 1}
    repo.set_merchant_rule("amazon", "🛍️ Amazon / E-commerce")
    repo.set_merchant_rule("Amazon", "💻 High-Tech")
    assert repo.merchant_rules() == {"AMAZON": "💻 High-Tech"}
    repo.save_last_tr_sync("2026-01-01T00:00:00")
    assert repo.last_tr_sync() == "2026-01-01T00:00:00"
