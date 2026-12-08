from parser import (
    STATUS_CANCELLED,
    build_manual_transaction_row,
    categorize,
    dedupe_rows,
    detect_and_flag_cancellations,
    flag_failed_payments,
    is_failed_payment,
    eur_to_cents,
    normalize_merchant,
    merge_rows,
    parse_row_date,
    read_csv_text,
    rows_to_csv_text,
)


def test_eur_to_cents_formats():
    assert eur_to_cents("€12,34") == 1234
    assert eur_to_cents("€1,234.56") == 123456
    assert eur_to_cents("€1.234,56") == 123456
    assert eur_to_cents("€1234,56") == 123456
    assert eur_to_cents("€1,234") == 123400
    assert eur_to_cents("12.5") == 1250
    assert eur_to_cents("-3") == -300
    assert eur_to_cents("") == 0
    assert eur_to_cents("abc") == 0


def test_parse_row_date():
    assert parse_row_date("5 Jan 2026").isoformat() == "2026-01-05"
    assert parse_row_date("05 Jan 2026").isoformat() == "2026-01-05"
    assert parse_row_date("2026-01-05").isoformat() == "2026-01-05"
    assert parse_row_date("31 Feb 2026") is None
    assert parse_row_date("") is None


def test_merge_pdf_row_matches_synced_row():
    synced = ["5 Jan 2026", "Card", "", "€1234,56", "", "AMAZON X", "", "", "", "", "7"]
    pdf = ["05 Jan 2026", "Card", "", "€1,234.56", "€10.00", "amazon x"]
    rows, added, skipped = merge_rows([synced], [pdf])
    assert (added, skipped, len(rows)) == (0, 1, 1)


def test_merge_keeps_distinct_tr_ids_and_new_rows_have_no_id():
    a = ["5 Jan 2026", "Card", "", "€5,00", "", "X", "", "", "id1", "", "1"]
    b = ["5 Jan 2026", "Card", "", "€5,00", "", "X", "", "", "id2", "", "99"]
    rows, added, skipped = merge_rows([a], [b])
    assert (added, skipped) == (1, 0)
    assert rows[1][10] == ""


def test_dedupe_rows_prefers_tr_id():
    a = ["5 Jan 2026", "Card", "", "€5,00", "", "X", "", "", "id1", ""]
    legacy = ["5 Jan 2026", "Card", "", "€5,00", "", "X", "", "", "", ""]
    kept, removed = dedupe_rows([a, legacy, list(legacy)])
    assert removed == 2 and kept[0][8] == "id1"


def test_cancellation_pair():
    d = ["1 Mar 2026", "Card", "", "€20,00", "", "SHOP", "Omlet", "", "", ""]
    c = ["3 Mar 2026", "Refund", "€20,00", "", "", "REFUND", "Card refund Omlet", "", "", ""]
    rows, n = detect_and_flag_cancellations([d, c])
    assert n == 1 and rows[0][9] == rows[1][9] == STATUS_CANCELLED


def test_failed_payment_detection():
    assert is_failed_payment("Omlet Abgelehnt")
    assert is_failed_payment("Amazon Pay Abgelehnt")
    assert is_failed_payment("Amazon Abgebrochen")
    assert is_failed_payment("Shop Declined")
    assert not is_failed_payment("Omlet")
    assert not is_failed_payment("Abgelehnt Bistro")  # statut seulement en fin de libellé
    assert normalize_merchant("Omlet Abgelehnt") == normalize_merchant("Omlet")


def test_flag_failed_payments_is_sticky_and_skips_credits():
    refused = ["7 Mar 2026", "Card payment", "", "€1519,40", "", "Omlet Abgelehnt", "", "", "", ""]
    paid = ["7 Mar 2026", "Card payment", "", "€1519,40", "", "Omlet", "", "", "", ""]
    kept = ["1 Feb 2026", "Card payment", "", "€10,00", "", "Shop Abgelehnt", "", "", "", "active"]
    credit = ["2 Feb 2026", "Deposit", "€10,00", "", "", "X Abgelehnt", "", "", "", ""]
    rows, n = flag_failed_payments([refused, paid, kept, credit])
    assert n == 1
    assert [r[9] for r in rows] == [STATUS_CANCELLED, "", "active", ""]


def test_exact_merchant_rule_wins_over_longer_fuzzy_rule():
    rules = {"SumUp": "🏋️ Sport / Loisirs", "SumUp  *sprl benetti a": "💐 Fleurs / Cadeaux",
             "LA": "🍕 Resto / Bar / Café", "LA PETITE GAYOLE": "✈️ Vacances / Hébergement"}
    assert categorize("SumUp", "SumUp *SHCMSM", "Card payment", rules) == "🏋️ Sport / Loisirs"
    assert categorize("SumUp  *sprl benetti a", "x", "Card payment", rules) == "💐 Fleurs / Cadeaux"
    assert categorize("LA", "LA THIERACHE", "Card payment", rules) == "🍕 Resto / Bar / Café"


def test_short_merchant_does_not_borrow_a_longer_rule():
    rules = {"LA CHAPELLE": "🍕 Resto / Bar / Café"}
    assert categorize("LA", "LA THIERACHE", "Card payment", rules) != "🍕 Resto / Bar / Café"


def test_csv_roundtrip_and_old_header():
    old = "DATE;TYPE;MONEY IN;MONEY OUT;BALANCE;DESCRIPTION;MERCHANT;CATEGORY\n5 Jan 2026;Card;;€1,00;;X;X;❓ Divers\n"
    rows = read_csv_text(old)
    assert len(rows) == 1 and len(rows[0]) == 11
    assert read_csv_text(rows_to_csv_text(rows)) == rows


def test_manual_row():
    row = build_manual_transaction_row("2026-02-03", "out", 12.5, "Virement", "❓ Divers")
    assert row[0] == "3 Feb 2026" and row[3] == "€12,50" and row[9] == "interne"
