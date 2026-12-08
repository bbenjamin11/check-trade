"""Outils MCP : lecture (mêmes règles de calcul que l'interface) et classement.

Dépense = sortie, hors statuts `annulee` / `interne` et hors catégorie « Virement interne ».
Montants renvoyés en euros (2 décimales) ; en base, centimes. Descriptions d'outils en anglais.
"""
from __future__ import annotations

import difflib
import re
import unicodedata
from collections import Counter, defaultdict
from datetime import date, timedelta

import parser as tx
from db.repository import Repository, row_to_record
from services import categorize_service

from .registry import ToolError, tool

DIVERS = "❓ Divers"
INTERNAL_CAT = "🔄 Virement interne / Non-dépense"
EXCLUDED = (tx.STATUS_CANCELLED, tx.STATUS_INTERNAL)
FIXED_KEY = "analysis.fixed"


# ------------------------------------------------------------------ outils communs

def eur(cents: int | float) -> float:
    return round(cents / 100, 2)


def norm(text: str) -> str:
    """Minuscules, sans accents ni emoji ni ponctuation : pour comparer des noms."""
    text = unicodedata.normalize("NFKD", text or "")
    text = "".join(c for c in text if not unicodedata.combining(c))
    return re.sub(r"[^a-z0-9]+", " ", text.lower()).strip()


def records(conn) -> list[dict]:
    """Toutes les opérations, tous comptes confondus (champ `account` : tr | belfius)."""
    out = categorize_service.all_records(Repository(conn))
    for r in out:
        r["month"] = r["date"][:7]
    return out


def counts(r: dict) -> bool:
    return r["status"] not in EXCLUDED and r["category"] != INTERNAL_CAT


def is_spend(r: dict) -> bool:
    return r["amount_cents"] < 0 and counts(r)


def is_income(r: dict) -> bool:
    return r["amount_cents"] > 0 and counts(r)


def categories() -> list[str]:
    return list(tx.load_categories_json().get("categories", {}).keys())


def resolve_category(name: str) -> str:
    cats = categories()
    if name in cats:
        return name
    wanted = norm(name)
    hits = [c for c in cats if norm(c) == wanted] or [c for c in cats if wanted and wanted in norm(c)]
    if len(hits) == 1:
        return hits[0]
    raise ToolError(f"unknown category {name!r}. Valid categories: " + " | ".join(cats))


def resolve_merchant(name: str, recs: list[dict]) -> str:
    merchants = {r["merchant"] for r in recs if r["merchant"]}
    if name in merchants:
        return name
    by_norm = defaultdict(list)
    for m in merchants:
        by_norm[norm(m)].append(m)
    if len(by_norm.get(norm(name), [])) == 1:
        return by_norm[norm(name)][0]
    close = difflib.get_close_matches(name.upper(), [m.upper() for m in merchants], n=5, cutoff=0.6)
    hint = f" Close matches: {', '.join(close)}." if close else ""
    raise ToolError(f"merchant {name!r} not found in transactions.{hint}")


def parse_day(value: str | None, name: str) -> date | None:
    if not value:
        return None
    try:
        return date.fromisoformat(value)
    except ValueError:
        raise ToolError(f"{name} must be a date YYYY-MM-DD") from None


def period(args: dict, default_days: int | None = None) -> tuple[date | None, date | None]:
    """date_from / date_to, ou month (YYYY-MM)."""
    if args.get("month"):
        m = args["month"]
        if not re.fullmatch(r"\d{4}-\d{2}", m):
            raise ToolError("month must be YYYY-MM")
        start = date.fromisoformat(m + "-01")
        end = (start.replace(day=28) + timedelta(days=4)).replace(day=1) - timedelta(days=1)
        return start, end
    start, end = parse_day(args.get("date_from"), "date_from"), parse_day(args.get("date_to"), "date_to")
    if start is None and end is None and default_days:
        end = date.today()
        start = end - timedelta(days=default_days - 1)
    if start and end and start > end:
        raise ToolError("date_from must be before date_to")
    return start, end


def in_period(r: dict, start: date | None, end: date | None) -> bool:
    return (start is None or r["date"] >= start.isoformat()) and (end is None or r["date"] <= end.isoformat())


def tx_out(r: dict) -> dict:
    return {"id": r["id"], "date": r["date"], "amount_eur": eur(r["amount_cents"]), "merchant": r["merchant"],
            "category": r["category"], "status": r["status"] or "active", "type": r["type"],
            "description": r["description"], "account": r.get("account", "tr")}


def freshness(conn) -> dict:
    repo = Repository(conn)
    sync = repo.get_kv("tr.last_sync") or {}
    last_import = conn.execute("SELECT MAX(at) FROM imports").fetchone()[0]
    return {"last_trade_republic_sync": sync.get("last_sync_at"), "last_import": last_import}


PERIOD_PROPS = {
    "date_from": {"type": "string", "maxLength": 10, "description": "Start date YYYY-MM-DD (inclusive)."},
    "date_to": {"type": "string", "maxLength": 10, "description": "End date YYYY-MM-DD (inclusive)."},
    "month": {"type": "string", "maxLength": 7, "description": "Shortcut for a whole month, YYYY-MM (overrides dates)."},
}


def by_key(recs, key: str) -> dict[str, int]:
    out: dict[str, int] = defaultdict(int)
    for r in recs:
        out[r[key] or "?"] += -r["amount_cents"]
    return out


# ------------------------------------------------------------------ lecture

@tool("get_overview", "Overview",
      "Start here. Data freshness, number of transactions, current month spending to date compared with the "
      "same day of the previous month, and how many expenses are still uncategorized. "
      "Example: get_overview {}", {})
def get_overview(conn, args, ctx):
    recs = records(conn)
    today = date.today()
    m = today.strftime("%Y-%m")
    prev_start = (today.replace(day=1) - timedelta(days=1)).replace(day=1)
    prev_same = prev_start.replace(day=min(today.day, 28 if prev_start.month == 2 else 30))
    spent = -sum(r["amount_cents"] for r in recs if is_spend(r) and r["month"] == m)
    prev = -sum(r["amount_cents"] for r in recs if is_spend(r) and prev_start.isoformat() <= r["date"] <= prev_same.isoformat())
    unc = [r for r in recs if is_spend(r) and r["category"] == DIVERS]
    balance = Repository(conn).tr_balance()
    return {
        "today": today.isoformat(),
        "data": freshness(conn),
        "transactions": len(recs),
        "first_date": recs[0]["date"] if recs else None,
        "last_date": recs[-1]["date"] if recs else None,
        "trade_republic_cash_balance": balance,
        "accounts": Repository(conn).accounts(),
        "current_month": {"month": m, "spent_to_date_eur": eur(spent),
                          "previous_month_same_day_eur": eur(prev), "difference_eur": eur(spent - prev)},
        "uncategorized": {"transactions": len(unc), "merchants": len({r["merchant"] for r in unc}),
                          "amount_eur": eur(-sum(r["amount_cents"] for r in unc))},
        "rules": "Expenses exclude statuses annulee/interne and the category " + INTERNAL_CAT,
    }


@tool("list_categories", "List categories",
      "All valid category names (use them exactly when classifying), with spending over the last 12 months, "
      "number of expenses and number of merchants. Example: list_categories {}", {})
def list_categories(conn, args, ctx):
    recs = records(conn)
    since = (date.today() - timedelta(days=365)).isoformat()
    spend = [r for r in recs if is_spend(r) and r["date"] >= since]
    total = Counter()
    n = Counter()
    merch = defaultdict(set)
    for r in spend:
        total[r["category"]] += -r["amount_cents"]
        n[r["category"]] += 1
        merch[r["category"]].add(r["merchant"])
    return {"categories": [
        {"name": c, "spent_last_12_months_eur": eur(total[c]), "expenses": n[c], "merchants": len(merch[c]),
         "note": "uncategorized bucket" if c == DIVERS else ("not counted as spending" if c == INTERNAL_CAT else None)}
        for c in categories()
    ]}


@tool("list_uncategorized", "List uncategorized merchants",
      "Merchants whose expenses are still in the uncategorized bucket (❓ Divers), grouped by merchant and sorted by "
      "total amount (largest first), with sample raw bank descriptions to help guess what they are. "
      "Example: list_uncategorized {\"limit\": 20}", {
          "properties": {
              "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 25},
              "offset": {"type": "integer", "minimum": 0, "maximum": 10000, "default": 0},
          }})
def list_uncategorized(conn, args, ctx):
    recs = [r for r in records(conn) if is_spend(r) and r["category"] == DIVERS]
    groups: dict[str, dict] = {}
    for r in recs:
        g = groups.setdefault(r["merchant"], {"merchant": r["merchant"], "count": 0, "total_cents": 0,
                                              "first_date": r["date"], "last_date": r["date"], "samples": []})
        g["count"] += 1
        g["total_cents"] += -r["amount_cents"]
        g["first_date"] = min(g["first_date"], r["date"])
        g["last_date"] = max(g["last_date"], r["date"])
        if r["description"] not in g["samples"] and len(g["samples"]) < 3:
            g["samples"].append(r["description"])
    ordered = sorted(groups.values(), key=lambda g: -g["total_cents"])
    page = ordered[args["offset"]: args["offset"] + args["limit"]]
    for g in page:
        g["total_eur"] = eur(g.pop("total_cents"))
        g["type"] = next((r["type"] for r in recs if r["merchant"] == g["merchant"]), "")
    return {"merchants_total": len(ordered), "transactions_total": len(recs),
            "amount_total_eur": eur(-sum(r["amount_cents"] for r in recs)),
            "offset": args["offset"], "merchants": page,
            "next_offset": args["offset"] + len(page) if args["offset"] + len(page) < len(ordered) else None}


@tool("search_transactions", "Search transactions",
      "Find transactions with filters (period, category, merchant or description text, amount range, uncategorized "
      "only). Newest first, paginated. Amounts: negative = money out. "
      "Example: search_transactions {\"text\": \"amazon\", \"date_from\": \"2026-01-01\"}", {
          "properties": {
              **PERIOD_PROPS,
              "text": {"type": "string", "maxLength": 100, "description": "Case/accent-insensitive search in merchant and description."},
              "category": {"type": "string", "maxLength": 80},
              "min_amount_eur": {"type": "number", "minimum": 0, "description": "Minimum absolute amount."},
              "max_amount_eur": {"type": "number", "minimum": 0, "description": "Maximum absolute amount."},
              "direction": {"type": "string", "enum": ["out", "in", "all"], "default": "all"},
              "account": {"type": "string", "enum": ["tr", "belfius"], "description": "Only this account (tr = Trade Republic)."},
              "uncategorized_only": {"type": "boolean", "default": False},
              "include_excluded": {"type": "boolean", "default": True,
                                   "description": "Include cancelled / internal transactions (flagged by status)."},
              "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50},
              "offset": {"type": "integer", "minimum": 0, "maximum": 100000, "default": 0},
          }})
def search_transactions(conn, args, ctx):
    start, end = period(args)
    cat = resolve_category(args["category"]) if args.get("category") else None
    text = norm(args.get("text") or "")
    lo = args.get("min_amount_eur")
    hi = args.get("max_amount_eur")
    out = []
    for r in records(conn):
        a = r["amount_cents"]
        if not in_period(r, start, end) or (cat and r["category"] != cat):
            continue
        if args["direction"] == "out" and a >= 0 or args["direction"] == "in" and a <= 0:
            continue
        if args.get("account") and r["account"] != args["account"]:
            continue
        if args["uncategorized_only"] and r["category"] != DIVERS:
            continue
        if not args["include_excluded"] and not counts(r):
            continue
        if lo is not None and abs(a) < lo * 100 or hi is not None and abs(a) > hi * 100:
            continue
        if text and text not in norm(f"{r['merchant']} {r['description']}"):
            continue
        out.append(r)
    out.sort(key=lambda r: (r["date"], r["id"] or 0), reverse=True)
    page = out[args["offset"]: args["offset"] + args["limit"]]
    return {"total": len(out), "sum_eur": eur(sum(r["amount_cents"] for r in out)), "offset": args["offset"],
            "transactions": [tx_out(r) for r in page],
            "next_offset": args["offset"] + len(page) if args["offset"] + len(page) < len(out) else None}


@tool("get_spending_summary", "Spending summary",
      "Total expenses, income and net for a period, with expenses per category (sorted). Default: last 30 days. "
      "Example: get_spending_summary {\"month\": \"2026-11\"}", {"properties": dict(PERIOD_PROPS)})
def get_spending_summary(conn, args, ctx):
    start, end = period(args, default_days=30)
    recs = [r for r in records(conn) if in_period(r, start, end)]
    spend = [r for r in recs if is_spend(r)]
    income = sum(r["amount_cents"] for r in recs if is_income(r))
    total = -sum(r["amount_cents"] for r in spend)
    cats = sorted(by_key(spend, "category").items(), key=lambda kv: -kv[1])
    return {"period": {"from": start.isoformat() if start else None, "to": end.isoformat() if end else None},
            "expenses_eur": eur(total), "income_eur": eur(income), "net_eur": eur(income - total),
            "expense_count": len(spend),
            "by_category": [{"category": c, "eur": eur(v), "share_pct": round(v / total * 100, 1) if total else 0}
                            for c, v in cats],
            "data": freshness(conn)}


def _status(diff: int, pct: float | None) -> str:
    if abs(diff) < 1000:
        return "stable"
    if pct is None:
        return "new"
    if pct <= -0.10:
        return "down"
    if pct < 0.10:
        return "stable"
    return "watch" if pct < 0.25 else "rising_fast"


@tool("compare_periods", "Compare two periods",
      "Compare expenses of period A with period B, per category and per merchant (largest increases first), with "
      "new merchants. Default: this month to date vs the same days of last month. Statuses mirror the app: down "
      "(<= -10%), stable (within 10% or 10 EUR), watch (+10..25%), rising_fast (> +25%). "
      "Example: compare_periods {\"a_from\": \"2026-11-01\", \"a_to\": \"2026-11-30\", \"b_from\": \"2026-10-01\", \"b_to\": \"2026-10-31\"}", {
          "properties": {
              "a_from": {"type": "string", "maxLength": 10}, "a_to": {"type": "string", "maxLength": 10},
              "b_from": {"type": "string", "maxLength": 10}, "b_to": {"type": "string", "maxLength": 10},
              "category": {"type": "string", "maxLength": 80, "description": "Restrict the merchant breakdown to one category."},
              "limit": {"type": "integer", "minimum": 1, "maximum": 50, "default": 15},
          }})
def compare_periods(conn, args, ctx):
    today = date.today()
    a_from = parse_day(args.get("a_from"), "a_from") or today.replace(day=1)
    a_to = parse_day(args.get("a_to"), "a_to") or today
    if args.get("b_from") or args.get("b_to"):
        b_from, b_to = parse_day(args.get("b_from"), "b_from"), parse_day(args.get("b_to"), "b_to")
        if not (b_from and b_to):
            raise ToolError("give both b_from and b_to")
    else:
        b_from = (a_from.replace(day=1) - timedelta(days=1)).replace(day=1)
        b_to = b_from + (a_to - a_from)
    recs = [r for r in records(conn) if is_spend(r)]
    A = [r for r in recs if in_period(r, a_from, a_to)]
    B = [r for r in recs if in_period(r, b_from, b_to)]
    cat = resolve_category(args["category"]) if args.get("category") else None

    def diff_rows(key, rows_a, rows_b):
        a, b = by_key(rows_a, key), by_key(rows_b, key)
        out = []
        for k in set(a) | set(b):
            d = a.get(k, 0) - b.get(k, 0)
            pct = d / b[k] if b.get(k) else None
            out.append({key: k, "a_eur": eur(a.get(k, 0)), "b_eur": eur(b.get(k, 0)), "diff_eur": eur(d),
                        "diff_pct": round(pct * 100, 1) if pct is not None else None, "status": _status(d, pct)})
        return sorted(out, key=lambda x: -x["diff_eur"])

    ma = [r for r in A if not cat or r["category"] == cat]
    mb = [r for r in B if not cat or r["category"] == cat]
    seen_before = {r["merchant"] for r in recs if r["date"] < a_from.isoformat()}
    new = by_key([r for r in ma if r["merchant"] not in seen_before], "merchant")
    ta, tb = -sum(r["amount_cents"] for r in A), -sum(r["amount_cents"] for r in B)
    return {
        "a": {"from": a_from.isoformat(), "to": a_to.isoformat(), "expenses_eur": eur(ta), "count": len(A)},
        "b": {"from": b_from.isoformat(), "to": b_to.isoformat(), "expenses_eur": eur(tb), "count": len(B)},
        "diff_eur": eur(ta - tb), "diff_pct": round((ta - tb) / tb * 100, 1) if tb else None,
        "by_category": diff_rows("category", A, B),
        "by_merchant": diff_rows("merchant", ma, mb)[: args["limit"]],
        "new_merchants": [{"merchant": m, "eur": eur(v)} for m, v in sorted(new.items(), key=lambda kv: -kv[1])][: args["limit"]],
    }


@tool("get_monthly_trend", "Monthly trend",
      "Monthly expenses (and number of expenses) for the last N months, for everything, one category or one merchant. "
      "The current month is partial. Example: get_monthly_trend {\"category\": \"Amazon\", \"months\": 12}", {
          "properties": {
              "category": {"type": "string", "maxLength": 80},
              "merchant": {"type": "string", "maxLength": 100},
              "months": {"type": "integer", "minimum": 1, "maximum": 36, "default": 12},
          }})
def get_monthly_trend(conn, args, ctx):
    recs = records(conn)
    cat = resolve_category(args["category"]) if args.get("category") else None
    merchant = resolve_merchant(args["merchant"], recs) if args.get("merchant") else None
    first = date.today().replace(day=1)
    months = []
    for _ in range(args["months"]):
        months.append(first.strftime("%Y-%m"))
        first = (first - timedelta(days=1)).replace(day=1)
    months.reverse()
    tot, n = Counter(), Counter()
    for r in recs:
        if is_spend(r) and r["month"] in months and (not cat or r["category"] == cat) and (not merchant or r["merchant"] == merchant):
            tot[r["month"]] += -r["amount_cents"]
            n[r["month"]] += 1
    full = [tot[m] for m in months[:-1]]
    return {"category": cat, "merchant": merchant,
            "months": [{"month": m, "eur": eur(tot[m]), "count": n[m]} for m in months],
            "average_full_months_eur": eur(sum(full) / len(full)) if full else None}


@tool("get_top_merchants", "Top merchants",
      "Merchants with the highest expenses in a period (default: last 90 days), with number of payments and average "
      "basket. Example: get_top_merchants {\"month\": \"2026-11\", \"limit\": 10}", {
          "properties": {**PERIOD_PROPS, "category": {"type": "string", "maxLength": 80},
                         "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 20}}})
def get_top_merchants(conn, args, ctx):
    start, end = period(args, default_days=90)
    cat = resolve_category(args["category"]) if args.get("category") else None
    recs = [r for r in records(conn) if is_spend(r) and in_period(r, start, end) and (not cat or r["category"] == cat)]
    tot, n, cats = Counter(), Counter(), {}
    for r in recs:
        tot[r["merchant"]] += -r["amount_cents"]
        n[r["merchant"]] += 1
        cats[r["merchant"]] = r["category"]
    return {"period": {"from": start.isoformat() if start else None, "to": end.isoformat() if end else None},
            "merchants": [{"merchant": m, "category": cats[m], "eur": eur(v), "count": n[m], "average_eur": eur(v / n[m])}
                          for m, v in tot.most_common(args["limit"])]}


@tool("get_merchant_details", "Merchant details",
      "Everything about one merchant: current category and whether it comes from a personal rule, number of "
      "transactions, total, first/last date, typical amount, sample raw descriptions, whether it is a fixed expense. "
      "Useful before classifying. Example: get_merchant_details {\"merchant\": \"SUMUP *PETITBISTRO\"}", {
          "required": ["merchant"],
          "properties": {"merchant": {"type": "string", "minLength": 1, "maxLength": 100}}})
def get_merchant_details(conn, args, ctx):
    recs = records(conn)
    m = resolve_merchant(args["merchant"], recs)
    rows = [r for r in recs if r["merchant"] == m]
    spend = [r for r in rows if r["amount_cents"] < 0]
    amounts = sorted(-r["amount_cents"] for r in spend)
    rule = conn.execute("SELECT category, source, updated_at FROM merchant_rules WHERE pattern = ?", (m.upper(),)).fetchone()
    fixed = (Repository(conn).get_kv(FIXED_KEY) or {}).get("merchants", {}).get(m)
    return {"merchant": m, "category": rows[-1]["category"] if rows else None,
            "personal_rule": dict(rule) if rule else None,
            "fixed_expense_manual": fixed,
            "transactions": len(rows), "total_out_eur": eur(sum(amounts)),
            "median_amount_eur": eur(amounts[len(amounts) // 2]) if amounts else None,
            "first_date": rows[0]["date"] if rows else None, "last_date": rows[-1]["date"] if rows else None,
            "samples": [tx_out(r) for r in rows[-5:]]}


# ------------------------------------------------------------------ écriture (classement)

ASSIGNMENT = {"type": "object", "additionalProperties": False, "required": ["merchant", "category"],
              "properties": {"merchant": {"type": "string", "minLength": 1, "maxLength": 100},
                             "category": {"type": "string", "minLength": 1, "maxLength": 80}}}


@tool("set_merchant_categories", "Classify merchants",
      "Assign a category to one or more merchants. Each assignment becomes a personal rule and re-categorizes ALL "
      "past and future transactions of that merchant. dry_run=true (default) changes nothing and returns how many "
      "transactions would change: show it to the user, wait for their confirmation, then call again with "
      "dry_run=false. Use exact category names from list_categories. "
      "Example: set_merchant_categories {\"assignments\": [{\"merchant\": \"PAYPAL *STEAMGAMES\", \"category\": \"🎮 Jeux vidéo\"}], \"dry_run\": true}",
      {"required": ["assignments"],
       "properties": {"assignments": {"type": "array", "minItems": 1, "maxItems": 50, "items": ASSIGNMENT},
                      "dry_run": {"type": "boolean", "default": True}}},
      writes=True)
def set_merchant_categories(conn, args, ctx):
    recs = records(conn)
    updates, seen = [], set()
    for a in args["assignments"]:
        m = resolve_merchant(a["merchant"], recs)
        if m.upper() in seen:
            raise ToolError(f"merchant {m!r} appears twice")
        seen.add(m.upper())
        updates.append((m, resolve_category(a["category"])))
    repo = Repository(conn)
    _, changes = categorize_service.simulate(repo, updates)
    current = defaultdict(Counter)
    for r in recs:
        current[r["merchant"].upper()][r["category"]] += 1
    result = [{"merchant": m, "category": c,
               "transactions": sum(current[m.upper()].values()),
               "would_change" if args["dry_run"] else "changed": sum(changes.get(m.upper(), Counter()).values()),
               "current_categories": dict(current[m.upper()])} for m, c in updates]
    other = {k: sum(v.values()) for k, v in changes.items() if k not in seen}
    payload = {"dry_run": args["dry_run"], "assignments": result,
               "total_transactions_changed": sum(sum(v.values()) for v in changes.values())}
    if other:
        payload["also_affected_merchants"] = other  # règle qui englobe d'autres marchands (nom contenu)
    if args["dry_run"]:
        payload["next_step"] = "Show this to the user; if they agree, call again with dry_run=false."
        return payload
    n = categorize_service.apply(repo, updates, source="mcp")
    payload["total_transactions_changed"] = n
    payload["_audit"] = f"{len(updates)} règle(s), {n} ligne(s) : " + "; ".join(f"{m} → {c}" for m, c in updates)
    return payload


@tool("set_transaction_status", "Set transaction status",
      "Mark one transaction as counted (active), cancelled (annulee: refunded, e.g. a purchase and its refund) or "
      "internal (interne: transfer between the user's own accounts). Cancelled and internal transactions are excluded "
      "from spending. Example: set_transaction_status {\"transaction_id\": 1234, \"status\": \"interne\"}",
      {"required": ["transaction_id", "status"],
       "properties": {"transaction_id": {"type": "integer", "minimum": 1},
                      "status": {"type": "string", "enum": ["active", "annulee", "interne"]}}},
      writes=True)
def set_transaction_status(conn, args, ctx):
    repo = Repository(conn)
    account = repo.account_of(args["transaction_id"])
    rows = repo.load_rows(account) if account else []
    idx = tx.find_row_index(rows, row_id=str(args["transaction_id"]))
    if idx is None:
        raise ToolError(f"transaction {args['transaction_id']} not found")
    old = rows[idx][9] or "active"
    rows[idx][9] = args["status"]
    repo.save_rows([rows[idx]], source="mcp", account=account)
    r = row_to_record(rows[idx])
    return {"transaction": tx_out(r), "previous_status": old,
            "_audit": f"#{args['transaction_id']} {old} → {args['status']}"}


@tool("set_fixed_expense", "Mark fixed expense",
      "Tell the app whether a merchant is a fixed, predictable expense (loan, insurance, energy, subscription, "
      "lessons…). 'yes' / 'no' override the automatic detection (same merchant in >= 3 of the last 4 months with a "
      "stable amount); 'auto' goes back to it. Example: set_fixed_expense {\"merchant\": \"ENGIE\", \"fixed\": \"yes\"}",
      {"required": ["merchant", "fixed"],
       "properties": {"merchant": {"type": "string", "minLength": 1, "maxLength": 100},
                      "fixed": {"type": "string", "enum": ["yes", "no", "auto"]}}},
      writes=True)
def set_fixed_expense(conn, args, ctx):
    m = resolve_merchant(args["merchant"], records(conn))
    repo = Repository(conn)
    data = repo.get_kv(FIXED_KEY) or {"merchants": {}}
    if args["fixed"] == "auto":
        data["merchants"].pop(m, None)
    else:
        data["merchants"][m] = args["fixed"] == "yes"
    repo.set_kv(FIXED_KEY, data)
    return {"merchant": m, "fixed": args["fixed"], "_audit": f"{m} fixe={args['fixed']}"}


# ------------------------------------------------------------------ import d'un relevé (Belfius)

IMPORT_TYPE = {"belfius": "Belfius"}


@tool("import_transactions", "Import bank statement",
      "Import the lines of a bank statement the user attached (e.g. a Belfius PDF, which has no CSV export). "
      "Read every line of the statement, in statement order, with the opening and closing balances printed on it. "
      "The import is refused unless opening balance + sum of amounts = closing balance (to the cent), so a missed "
      "or misread line is caught. Lines already in the database (same account, date and amount) are skipped, so "
      "re-importing an overlapping statement is safe. 'description': the counterparty or merchant name, short and "
      "clean (e.g. 'Colruyt Waterloo', 'Engie', 'Jean Dupont'), because merchants and categories are derived from it; "
      "put the raw communication in 'details'. Set internal=true for transfers between the user's own accounts "
      "(Belfius <-> Trade Republic, savings): they are then excluded from spending. Optional 'category' (exact name "
      "from list_categories) creates a merchant rule when the merchant is still uncategorized. "
      "dry_run=true (default) checks and previews without writing: show the user the totals, the balance check, the "
      "skipped duplicates and the proposed categories, then call again with dry_run=false once they agree. "
      "An import can be undone as a whole by the user in the app (Connexions IA). Example: import_transactions "
      "{\"statement_label\": \"Belfius 2026-11\", \"opening_balance_eur\": 1520.30, \"closing_balance_eur\": 1312.05, "
      "\"transactions\": [{\"date\": \"2026-11-03\", \"amount_eur\": -54.20, \"description\": \"Colruyt Waterloo\", "
      "\"details\": \"ACHAT BANCONTACT 02/11 COLRUYT WATERLOO\", \"category\": \"Courses\"}]}", {
          "required": ["statement_label", "opening_balance_eur", "closing_balance_eur", "transactions"],
          "properties": {
              "account": {"type": "string", "enum": ["belfius"], "default": "belfius"},
              "statement_label": {"type": "string", "minLength": 1, "maxLength": 80,
                                  "description": "Statement name/number and period, e.g. 'Belfius 2026-11 n°11'."},
              "opening_balance_eur": {"type": "number", "minimum": -1000000, "maximum": 10000000},
              "closing_balance_eur": {"type": "number", "minimum": -1000000, "maximum": 10000000},
              "transactions": {"type": "array", "minItems": 1, "maxItems": 500, "items": {
                  "type": "object", "additionalProperties": False,
                  "required": ["date", "amount_eur", "description"],
                  "properties": {
                      "date": {"type": "string", "maxLength": 10, "description": "Booking date YYYY-MM-DD."},
                      "amount_eur": {"type": "number", "minimum": -1000000, "maximum": 1000000,
                                     "description": "Negative = money out, positive = money in."},
                      "description": {"type": "string", "minLength": 1, "maxLength": 120},
                      "details": {"type": "string", "maxLength": 300},
                      "internal": {"type": "boolean", "default": False},
                      "category": {"type": "string", "maxLength": 80},
                  }}},
              "dry_run": {"type": "boolean", "default": True},
          }},
      writes=True)
def import_transactions(conn, args, ctx):
    repo = Repository(conn)
    account = args["account"]
    type_ = IMPORT_TYPE[account]
    opening = round(args["opening_balance_eur"] * 100)
    closing = round(args["closing_balance_eur"] * 100)
    lines = []
    for i, t in enumerate(args["transactions"], start=1):
        day = parse_day(t["date"], f"transactions[{i - 1}].date")
        if day > date.today():
            raise ToolError(f"line {i}: date {day} is in the future")
        cents = round(t["amount_eur"] * 100)
        if cents == 0:
            raise ToolError(f"line {i}: amount is zero")
        lines.append({"line": i, "date": day.isoformat(), "amount_cents": cents,
                      "description": " ".join(t["description"].split()), "note": t.get("details") or "",
                      "internal": t["internal"], "wanted": resolve_category(t["category"]) if t.get("category") else None})

    total = sum(x["amount_cents"] for x in lines)
    if opening + total != closing:
        raise ToolError(
            f"balance check failed: opening {eur(opening)} + lines {eur(total)} = {eur(opening + total)}, "
            f"but closing balance is {eur(closing)} (difference {eur(closing - opening - total)}). "
            "A line is probably missing, duplicated or has a wrong sign/amount. Nothing was imported.")
    running = opening
    for x in lines:
        running += x["amount_cents"]
        x["balance_cents"] = running

    # doublons : même compte, même date, même montant (multiensemble)
    have = Counter()
    existing = [r for r in records(conn) if r["account"] == account]
    for r in existing:
        have[(r["date"], r["amount_cents"])] += 1
    new, skipped = [], []
    for x in lines:
        key = (x["date"], x["amount_cents"])
        if have[key]:
            have[key] -= 1
            skipped.append(x)
        else:
            new.append(x)

    # continuité avec ce qui est déjà en base
    warnings = []
    before = [r for r in existing if r["date"] < lines[0]["date"] and r["balance_cents"] is not None]
    if before and before[-1]["balance_cents"] != opening:
        warnings.append(f"last known {account} balance before this statement is {eur(before[-1]['balance_cents'])} "
                        f"on {before[-1]['date']}, not {eur(opening)}: a statement may be missing in between.")

    # catégories : règles actuelles, puis propositions pour les marchands encore non classés
    rules = repo.merchant_rules()
    proposed: dict[str, str] = {}
    for x in new:
        x["merchant"] = tx.normalize_merchant(x["description"])
        x["category"] = tx.categorize(x["merchant"], x["description"], type_, user_known_merchants=rules)
        key = x["merchant"].strip().upper()
        if x["wanted"] and x["category"] == DIVERS and key:
            if proposed.get(key, x["wanted"]) != x["wanted"]:
                raise ToolError(f"merchant {x['merchant']!r} gets two different categories "
                                f"({proposed[key]} / {x['wanted']}); pick one")
            proposed[key] = x["wanted"]
    for x in new:
        if x["category"] == DIVERS and x["merchant"].strip().upper() in proposed:
            x["category"] = proposed[x["merchant"].strip().upper()]

    def show(x):
        out = {"line": x["line"], "date": x["date"], "amount_eur": eur(x["amount_cents"]),
               "description": x["description"]}
        if "merchant" in x:
            out.update(merchant=x["merchant"], category=x["category"])
        if x["internal"]:
            out["status"] = "interne"
        return out

    payload = {
        "dry_run": args["dry_run"], "account": account, "statement": args["statement_label"],
        "balance_check": f"OK: {eur(opening)} + {eur(total)} = {eur(closing)}",
        "lines_in_statement": len(lines), "to_import": len(new), "skipped_duplicates": len(skipped),
        "money_in_eur": eur(sum(x["amount_cents"] for x in new if x["amount_cents"] > 0)),
        "money_out_eur": eur(-sum(x["amount_cents"] for x in new if x["amount_cents"] < 0)),
        "still_uncategorized": sum(1 for x in new if x["category"] == DIVERS and not x["internal"]),
        "new_merchant_rules": [{"merchant": m, "category": c} for m, c in proposed.items()],
        "warnings": warnings,
        "lines": [show(x) for x in new][:100],
        "skipped": [show(x) for x in skipped][:50],
    }
    if args["dry_run"]:
        payload["next_step"] = ("Show this to the user (totals, balance check, duplicates, categories); "
                                "if they agree, call again with the same arguments and dry_run=false.")
        return payload
    if not new:
        payload["result"] = "nothing to import: every line is already in the database"
        return payload
    import_id = repo.import_records(account, [
        {"date": x["date"], "type": type_, "amount_cents": x["amount_cents"], "balance_cents": x["balance_cents"],
         "description": x["description"], "note": x["note"],
         "status": tx.STATUS_INTERNAL if x["internal"] else ""} for x in new],
        source="mcp", skipped=len(skipped), detail=args["statement_label"])
    categorize_service.apply(repo, list(proposed.items()), source="mcp")
    categorize_service.refresh(repo)
    payload["import_id"] = import_id
    payload["result"] = (f"{len(new)} transactions imported (import #{import_id}). "
                         "The user can undo it in the app: + menu → Connexions IA.")
    payload["_audit"] = f"import #{import_id} {args['statement_label']} : {len(new)} ligne(s), {len(skipped)} doublon(s)"
    return payload


# ------------------------------------------------------------------ budgets mensuels par catégorie

def shift_month(month: str, delta: int) -> str:
    y, m = map(int, month.split("-"))
    i = y * 12 + (m - 1) + delta
    return f"{i // 12:04d}-{i % 12 + 1:02d}"


def spend_by_month_category(recs) -> dict[tuple[str, str], int]:
    out: dict[tuple[str, str], int] = defaultdict(int)
    for r in recs:
        if is_spend(r):
            out[(r["month"], r["category"])] += -r["amount_cents"]
    return out


def budget_context(conn, month: str):
    recs = records(conn)
    by = spend_by_month_category(recs)
    last6 = [shift_month(month, -i) for i in range(1, 7)]
    have = {r["month"] for r in recs}
    used = [m for m in last6 if m in have] or last6
    avg = lambda c: round(sum(by.get((m, c), 0) for m in used) / len(used))  # noqa: E731
    return by, avg, len(used)


@tool("get_budgets", "Budgets status",
      "Monthly budget per category: budget, spent this month, expected spending by today at a steady pace, remaining, "
      "state (on_track / ahead_of_pace / over_budget), average of the last 6 months and last month. Also lists "
      "categories WITHOUT a budget with their 6-month average, to help propose budgets. "
      "Example: get_budgets {} or get_budgets {\"month\": \"2026-11\"}",
      {"properties": {"month": {"type": "string", "maxLength": 7, "description": "YYYY-MM, default current month."}}})
def get_budgets(conn, args, ctx):
    from services import budget_service

    today = date.today()
    month = args.get("month") or today.strftime("%Y-%m")
    if not re.fullmatch(r"\d{4}-\d{2}", month):
        raise ToolError("month must be YYYY-MM")
    budgets = budget_service.get(Repository(conn))
    by, avg, n = budget_context(conn, month)
    rows = []
    for c, b in sorted(budgets.items(), key=lambda kv: -kv[1]):
        spent = by.get((month, c), 0)
        p = budget_service.pace(b, spent, today, month)
        rows.append({"category": c, "budget_eur": eur(b), "spent_eur": eur(spent),
                     "expected_by_today_eur": eur(p["expected_by_today_cents"]), "remaining_eur": eur(p["remaining_cents"]),
                     "state": p["state"], "avg_last_6_months_eur": eur(avg(c)),
                     "last_month_eur": eur(by.get((shift_month(month, -1), c), 0))})
    without = sorted(({"category": c, "avg_last_6_months_eur": eur(avg(c)),
                       "last_month_eur": eur(by.get((shift_month(month, -1), c), 0))}
                      for c in categories() if c not in budgets and c not in (INTERNAL_CAT,) and avg(c) > 0),
                     key=lambda x: -x["avg_last_6_months_eur"])
    tb = sum(budgets.values())
    ts = sum(by.get((month, c), 0) for c in budgets)
    return {"month": month, "day": budget_service.pace(1, 0, today, month)["day"],
            "budgets": rows, "total": {"budget_eur": eur(tb), "spent_in_budgeted_categories_eur": eur(ts)},
            "spent_without_budget_eur": eur(sum(v for (m, c), v in by.items() if m == month and c not in budgets)),
            "categories_without_budget": without, "average_based_on_months": n,
            "note": "Pace is linear over the month; fixed expenses paid early in the month look 'ahead_of_pace'."}


@tool("set_budgets", "Set monthly budgets",
      "Set or remove monthly budgets per category (amount in EUR per month; remove=true deletes the budget). "
      "dry_run=true (default) shows the proposal next to the 6-month average and last month without saving: present "
      "it to the user, then call again with dry_run=false once they agree. Base proposals on get_budgets "
      "(averages), the user's goals and fixed expenses. Example: set_budgets {\"budgets\": [{\"category\": \"courses\", "
      "\"monthly_eur\": 450}], \"dry_run\": true}", {
          "required": ["budgets"],
          "properties": {
              "budgets": {"type": "array", "minItems": 1, "maxItems": 40, "items": {
                  "type": "object", "additionalProperties": False, "required": ["category"],
                  "properties": {"category": {"type": "string", "maxLength": 80},
                                 "monthly_eur": {"type": "number", "minimum": 1, "maximum": 1000000},
                                 "remove": {"type": "boolean", "default": False}}}},
              "dry_run": {"type": "boolean", "default": True},
          }},
      writes=True)
def set_budgets(conn, args, ctx):
    from services import budget_service

    repo = Repository(conn)
    current = budget_service.get(repo)
    month = date.today().strftime("%Y-%m")
    by, avg, _ = budget_context(conn, month)
    changes: dict[str, int | None] = {}
    lines = []
    for b in args["budgets"]:
        cat = resolve_category(b["category"])
        if cat == INTERNAL_CAT:
            raise ToolError(f"{cat} is not counted as spending: no budget")
        if b["remove"]:
            new = None
        elif b.get("monthly_eur") is None:
            raise ToolError(f"{cat}: give monthly_eur or remove=true")
        else:
            new = round(b["monthly_eur"] * 100)
        changes[cat] = new
        lines.append({"category": cat, "previous_eur": eur(current[cat]) if cat in current else None,
                      "new_eur": eur(new) if new is not None else None,
                      "avg_last_6_months_eur": eur(avg(cat)),
                      "last_month_eur": eur(by.get((shift_month(month, -1), cat), 0)),
                      "spent_this_month_eur": eur(by.get((month, cat), 0))})
    after = {**current, **{c: v for c, v in changes.items() if v is not None}}
    for c, v in changes.items():
        if v is None:
            after.pop(c, None)
    payload = {"dry_run": args["dry_run"], "changes": lines, "total_monthly_budget_eur": eur(sum(after.values()))}
    if args["dry_run"]:
        payload["next_step"] = "Show this to the user; if they agree, call again with dry_run=false."
        return payload
    try:
        budget_service.update(repo, changes)
    except ValueError as e:
        raise ToolError(str(e)) from None
    payload["_audit"] = "; ".join(f"{c} → {eur(v) if v is not None else 'retiré'}" for c, v in changes.items())
    return payload
