#!/usr/bin/env python3
"""
Relevés Trade Republic : extraction PDF, normalisation des marchands, catégorisation,
et opérations sur les lignes (fusion sans doublon, recatégorisation, annulations).

Une « ligne » est une liste de chaînes au format COLNAMES (c'est aussi le format du CSV
renvoyé au navigateur). Le stockage, lui, est en SQLite (db/repository.py).
"""

from __future__ import annotations

import csv
import io
import json
import logging
import re
from dataclasses import dataclass
from datetime import date as _date
from pathlib import Path

import pdfplumber

logger = logging.getLogger(__name__)

# ── Zones X réelles ───────────────────────────────────────────────────────────
X_DAY       = (70,   96)
X_MONTH     = (84,  102)
X_TYPE      = (100, 146)
X_DESC      = (146, 409)
X_MONEY_IN  = (405, 443)
X_MONEY_OUT = (441, 482)
X_BALANCE   = (482, 525)
X_YEAR      = (70,   96)

RE_AMOUNT = re.compile(r"^€[\d,.]+$")
RE_DAY    = re.compile(r"^\d{1,2}$")
RE_MONTH  = re.compile(r"^(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)$", re.I)
RE_YEAR   = re.compile(r"^20\d{2}$")

CREDIT_TYPES = frozenset([
    "interest", "deposit", "earnings", "saveback", "refund",
    "reward", "income", "dividend",
])

SKIP_Y_MAX        = 160
SKIP_Y_MIN_FOOTER = 750

# ── Nouvelles colonnes ────────────────────────────────────────────────────────
COLNAMES = [
    "DATE", "TYPE", "MONEY IN", "MONEY OUT",
    "BALANCE", "DESCRIPTION", "MERCHANT", "CATEGORY", "TR_ID", "STATUS", "ID",
]
# ID = identifiant de la ligne en base SQLite ("" pour une ligne pas encore enregistree).

# ── Statuts de transaction ────────────────────────────────────────────────────
# ""          : jamais evalue (comportement historique, compte comme une depense normale)
# "active"    : evalue et confirme comme une VRAIE depense/entree (sticky, ignore par la
#               detection auto meme si un match d'annulation apparait plus tard)
# "annulee"   : paire debit/credit annulee (carte annulee, remboursement, etc.) — exclue
#               des totaux/graphiques
# "interne"   : virement interne / transaction non-depense saisie manuellement — exclue
#               des totaux/graphiques
STATUS_ACTIVE    = "active"
STATUS_CANCELLED = "annulee"
STATUS_INTERNAL  = "interne"
STATUS_EXCLUDED  = frozenset({STATUS_CANCELLED, STATUS_INTERNAL})

# Paiement carte refusé ou interrompu : Trade Republic le montre avec son montant, mais rien
# n'est débité. Le libellé se termine par le statut (« Omlet Abgelehnt », « Amazon Abgebrochen »,
# selon la langue de l'appli TR). Voir flag_failed_payments().
_FAILED_PAYMENT_RE = re.compile(
    r"\s+(abgelehnt|abgebrochen|declined|rejected|cancell?ed|refus[ée]e?|annul[ée]e?)\s*$",
    re.I,
)


def is_failed_payment(description: str) -> bool:
    """Vrai si le libellé TR se termine par un statut de paiement refusé / interrompu."""
    return bool(_FAILED_PAYMENT_RE.search(description or ""))

# ══════════════════════════════════════════════════════════════════════════════
#  NORMALISATION MARCHAND
#  Chaque règle : (regex, nom_normalisé)
#  Ordre important : du plus spécifique au plus général
# ══════════════════════════════════════════════════════════════════════════════
_MERCHANT_RULES: list[tuple[re.Pattern, str]] = [
    # ── Bruit Trade Republic ──────────────────────────────────────────────────
    # (nettoyé avant matching, voir normalize_desc())

    # ── Grande distribution ───────────────────────────────────────────────────
    (re.compile(r"carrefour",           re.I), "Carrefour"),
    (re.compile(r"intermarche|intermarché", re.I), "Intermarché"),
    (re.compile(r"delhaize",            re.I), "Delhaize"),
    (re.compile(r"lidl",                re.I), "Lidl"),
    (re.compile(r"colruyt",             re.I), "Colruyt"),
    (re.compile(r"aldi",                re.I), "Aldi"),

    # ── Amazon (toutes variantes) ─────────────────────────────────────────────
    (re.compile(r"amazon|amzn\s*mktp|amazon\.fr|amazon\.com", re.I), "Amazon"),

    # ── Restauration rapide ───────────────────────────────────────────────────
    (re.compile(r"quick\b",             re.I), "Quick"),
    (re.compile(r"burger\s*king",       re.I), "Burger King"),
    (re.compile(r"mc\s*donald|mac\s*donald", re.I), "McDonald's"),
    (re.compile(r"kfc\b",               re.I), "KFC"),
    (re.compile(r"pizza\s*hut",         re.I), "Pizza Hut"),
    (re.compile(r"lunch\s*garden",      re.I), "Lunch Garden"),
    (re.compile(r"frit.?house",         re.I), "Frit'House"),

    # ── Boulangeries ─────────────────────────────────────────────────────────
    (re.compile(r"boulangerie\s+louise",re.I), "Boulangerie Louise"),
    (re.compile(r"boulangerie\s+gozee", re.I), "Boulangerie Gozée"),
    (re.compile(r"boulangerie\s+heind", re.I), "Boulangerie Heindrichs"),

    # ── Bricolage ────────────────────────────────────────────────────────────
    (re.compile(r"brico\b",             re.I), "Brico"),
    (re.compile(r"leroy\s*merlin",      re.I), "Leroy Merlin"),

    # ── Sport ────────────────────────────────────────────────────────────────
    (re.compile(r"decathlon",           re.I), "Decathlon"),
    (re.compile(r"go\s*sport",          re.I), "Go Sport"),

    # ── Mode / Textile ────────────────────────────────────────────────────────
    (re.compile(r"jules\b",             re.I), "Jules"),
    (re.compile(r"orchestra\b",         re.I), "Orchestra"),
    (re.compile(r"veritas\b",           re.I), "Veritas"),
    (re.compile(r"north\s*face",        re.I), "The North Face"),
    (re.compile(r"c\s*&\s*a\b",         re.I), "C&A"),
    (re.compile(r"vinted\b",            re.I), "Vinted"),

    # ── Maison / Déco ────────────────────────────────────────────────────────
    (re.compile(r"ikea",                re.I), "IKEA"),
    (re.compile(r"action\b",            re.I), "Action"),
    (re.compile(r"back\s*market",       re.I), "Back Market"),
    (re.compile(r"jysk\b",              re.I), "JYSK"),

    # ── Santé ────────────────────────────────────────────────────────────────
    (re.compile(r"pharmacie\s+triffaux",re.I), "Pharmacie Triffaux"),
    (re.compile(r"pharmacie\s+briclet", re.I), "Pharmacie Briclet"),
    (re.compile(r"pharmacie",           re.I), "Pharmacie"),
    (re.compile(r"medi.?market",        re.I), "Medi-Market"),
    (re.compile(r"ghdc|hpb\s+mons",     re.I), "Hôpital (GHdC/HPB)"),
    (re.compile(r"bkb\s+dental",        re.I), "BKB Dental"),
    (re.compile(r"cabinet\s+veterin|vetov", re.I), "Vétérinaire"),
    (re.compile(r"centre\s+de\s+guidance", re.I), "Centre de Guidance"),
    (re.compile(r"medi.?market\s+pharmacie", re.I), "Medi-Market Pharmacie"),
    (re.compile(r"pay[* ]*point\s+de\s+mire\s+du\s+b", re.I), "Point de Mire du B"),

    # ── Loisirs / Culture ────────────────────────────────────────────────────
    (re.compile(r"pairi\s+daiza",       re.I), "Pairi Daiza"),
    (re.compile(r"vayamundo",           re.I), "Vayamundo"),
    (re.compile(r"zevent",              re.I), "ZEvent"),
    (re.compile(r"king\s+jouet",        re.I), "King Jouet"),
    (re.compile(r"bd\s+world",          re.I), "BD World"),
    (re.compile(r"neuhaus",             re.I), "Neuhaus"),

    # ── Restaurants / Bars ───────────────────────────────────────────────────
    (re.compile(r"bocca\s+felice",      re.I), "La Bocca Felice"),
    (re.compile(r"glacier\s+devilers",  re.I), "Glacier Devilers"),
    (re.compile(r"pizza\s+del\s+tiglio",re.I), "Pizza Del Tiglio"),
    (re.compile(r"delirium\s+cafe",     re.I), "Delirium Café"),
    (re.compile(r"temple\s+d.?l.?biere",re.I), "Temple de la Bière"),
    (re.compile(r"brasse.?temps",       re.I), "Brasse-Temps"),
    (re.compile(r"cafe\s+des\s+sports", re.I), "Café des Sports"),
    (re.compile(r"poke\s+bulles",       re.I), "Poké Bulles"),
    (re.compile(r"snack\s+sultan",      re.I), "Snack Sultan"),
    (re.compile(r"ls\s+tasty",          re.I), "LS Tasty"),
    (re.compile(r"oil\s*&\s*vinegar",   re.I), "Oil & Vinegar"),
    (re.compile(r"luxus\s+couillet",    re.I), "Luxus Couillet"),
    (re.compile(r"asie\s+a\s+tik",      re.I), "Asie à Tik"),

    # ── Streaming / IA / Abonnements ────────────────────────────────────────
    (re.compile(r"mistral\.ai",         re.I), "Mistral.AI"),
    (re.compile(r"netflix",             re.I), "Netflix"),
    (re.compile(r"spotify",             re.I), "Spotify"),
    (re.compile(r"youtube|google\s+youtube", re.I), "YouTube Premium"),
    (re.compile(r"disney",              re.I), "Disney+"),
    (re.compile(r"apple",               re.I), "Apple"),
    (re.compile(r"mammouth",            re.I), "Mammouth"),
    (re.compile(r"shcmsm",              re.I), "SHCMSM"),
    (re.compile(r"cofeo",               re.I), "Cofeo Services"),

    # ── Transport / Mobilité ─────────────────────────────────────────────────
    (re.compile(r"ryanair",             re.I), "Ryanair"),
    (re.compile(r"charleroi\s+terminal|bsca", re.I), "BSCA (Aéroport Charleroi)"),
    (re.compile(r"texaco",              re.I), "Texaco"),
    (re.compile(r"shell\b",             re.I), "Shell"),
    (re.compile(r"q8\b",                re.I), "Q8"),
    (re.compile(r"autoroutes?\s+asf",   re.I), "Autoroutes ASF"),
    (re.compile(r"parking\s+reep",      re.I), "Parking REEP"),
    (re.compile(r"ghdc\s+bornes\s+parking", re.I), "GHdC Parking"),
    (re.compile(r"charleroi\s+p2a",     re.I), "Parking Charleroi P2A"),
    (re.compile(r"mondial\s+car",       re.I), "Mondial Car"),

    # ── Investissement ───────────────────────────────────────────────────────
    (re.compile(r"savings plan.*?FR0000073272", re.I), "Savings Plan — SAFRAN"),
    (re.compile(r"savings plan.*?IE00B4L5Y983", re.I), "Savings Plan — iShares MSCI World"),
    (re.compile(r"savings plan.*?US67066G1040", re.I), "Savings Plan — NVIDIA"),
    (re.compile(r"savings plan.*?FR0000120271", re.I), "Savings Plan — TotalEnergies"),
    (re.compile(r"savings plan.*?FR0000121972", re.I), "Savings Plan — Schneider Electric"),
    (re.compile(r"savings plan",         re.I), "Savings Plan — Autre"),
    (re.compile(r"execution trade|direct purchase", re.I), "Achat Titre Direct"),
    (re.compile(r"private markets",      re.I), "Private Markets"),

    # ── Divers / Transferts ──────────────────────────────────────────────────
    (re.compile(r"payout to transit",    re.I), "PayOut Transit"),
    (re.compile(r"cash\s+reward|saveback", re.I), "Saveback / Reward"),
    (re.compile(r"vrbo",                 re.I), "VRBO (Location vacances)"),
]

# ══════════════════════════════════════════════════════════════════════════════
#  CATÉGORISATION (cathegorie.json : known_merchants + priority_order + mots-clés)
# ══════════════════════════════════════════════════════════════════════════════
_CAT_CONFIG: dict | None = None

DATA_DIR = Path(__file__).resolve().parent / "data"
CAT_FILE = DATA_DIR / "cathegorie.json"

def reload_category_config() -> None:
    """Invalide le cache après modification de cathegorie.json."""
    global _CAT_CONFIG
    _CAT_CONFIG = None


def _get_category_config() -> dict:
    global _CAT_CONFIG
    if _CAT_CONFIG is None:
        if not CAT_FILE.is_file():
            raise FileNotFoundError(f"Fichier catégories introuvable : {CAT_FILE}")
        with open(CAT_FILE, encoding="utf-8") as f:
            _CAT_CONFIG = json.load(f)
    return _CAT_CONFIG


def load_categories_json() -> dict:
    """Lit cathegorie.json sans passer par le cache (pour écriture fusionnée)."""
    with open(CAT_FILE, encoding="utf-8") as f:
        return json.load(f)


def _known_merchant_match(merchant_upper: str, key: str) -> bool:
    """Correspondance marchand connu (clés courtes = égalité stricte)."""
    ku = key.upper().strip()
    if not ku:
        return False
    m = merchant_upper.strip()
    if m == ku:
        return True
    if len(ku) <= 3 or len(m) <= 3:
        # « LA » (LA THIERACHE) ne doit pas prendre la règle de « LA CHAPELLE », ni l'inverse
        return False
    return ku in m or m in ku


def _lookup_known_merchant(merchant_upper: str, rules: dict[str, str]) -> str | None:
    """Règle du marchand : égalité exacte d'abord, puis correspondance floue (clé la plus longue).
    Sans ça, la règle « SumUp *sprl benetti » (plus longue) passait avant celle de « SumUp »."""
    m = merchant_upper.strip()
    for key, cat in rules.items():
        if key.upper().strip() == m:
            return cat
    for key in sorted(rules.keys(), key=len, reverse=True):
        if _known_merchant_match(m, key):
            return rules[key]
    return None


def categorize(
    merchant: str,
    raw_desc: str,
    type_: str,
    user_known_merchants: dict[str, str] | None = None,
) -> str:
    """
    Catégorise via cathegorie.json : known_merchants (priorité),
    puis categories dans priority_order (mots-clés + marchands par catégorie).
    """
    cfg = _get_category_config()
    cats = cfg["categories"]
    known = cfg["known_merchants"]
    order = cfg["priority_order"]
    default = next(
        (n for n in order if n in cats and n.startswith("❓")),
        "❓ Divers",
    )

    desc = _clean_raw(raw_desc)
    haystack = f"{type_} {desc} {merchant}".lower()
    merch_u = merchant.upper().strip()

    # Priorité 1 : préférences utilisateur (si présentes)
    if user_known_merchants:
        found = _lookup_known_merchant(merch_u, user_known_merchants)
        if found:
            return found

    # Priorité 2 : mapping global partagé
    found = _lookup_known_merchant(merch_u, known)
    if found:
        return found

    for name in order:
        if name == "known_merchants" or name not in cats:
            continue
        entry = cats[name]
        for kw in entry.get("keywords", []):
            if kw.lower() in haystack:
                return name
        for mer in entry.get("merchants", []):
            mu = mer.upper().strip()
            if not mu:
                continue
            if mu in merch_u or merch_u in mu or mu.lower() in haystack:
                return name

    type_low = type_.lower()
    if any(k in type_low for k in ("interest", "dividend", "earnings", "saveback")):
        bank = "🏦 Banque / Finance / Investissement"
        if bank in cats:
            return bank
    if "transfer" in type_low:
        bank = "🏦 Banque / Finance / Investissement"
        if bank in cats:
            return bank
    if "trade" in type_low:
        bank = "🏦 Banque / Finance / Investissement"
        if bank in cats:
            return bank
    return default


def _clean_raw(raw: str) -> str:
    """Nettoyage du bruit avant toute normalisation."""
    s = raw
    # Préfixe parasite "BRUNNENSTRASSE 19-21 10119 BERLIN DESCRIPTION MONEY IN MONEY OUT BALANCE"
    s = re.sub(
        r"BRUNNENSTRASSE\s+\S+\s+\S+\s+BERLIN\s+DESCRIPTION\s+"
        r"MONEY\s+IN\s+MONEY\s+OUT\s+BALANCE\s*",
        "", s, flags=re.I,
    )
    # Quantités trading en début "0.123456 "
    s = re.sub(r"^\d+\.\d{4,}\s+", "", s)
    # Suffixe "null"
    s = re.sub(r"null$", "", s, flags=re.I)
    # Statut d'un paiement refusé ("Omlet Abgelehnt" -> "Omlet", même marchand que le vrai paiement)
    s = _FAILED_PAYMENT_RE.sub("", s)
    # Références commande Amazon "*XXXXXXXX"
    s = re.sub(r"\*[A-Z0-9]{6,12}\d?$", "", s)
    return s.strip()


def normalize_merchant(raw_desc: str) -> str:
    """
    Retourne le nom du marchand normalisé.
    Conserve la description originale en fallback.
    """
    s = _clean_raw(raw_desc)
    for pattern, merchant in _MERCHANT_RULES:
        if pattern.search(s):
            return merchant
    # Fallback : nettoyage cosmétique (supprime codes/IDs résiduels)
    s = re.sub(r"\s+[A-Z0-9]{8,}$", "", s)
    s = re.sub(r"\s+\d{3,}$", "", s).strip()
    return s or "—"


# ══════════════════════════════════════════════════════════════════════════════
#  DATACLASS TRANSACTION (inchangée sauf vers_ligne)
# ══════════════════════════════════════════════════════════════════════════════

def in_zone(x: float, zone: tuple[int, int]) -> bool:
    return zone[0] <= x < zone[1]


@dataclass
class Transaction:
    day:       str = ""
    month:     str = ""
    year:      str = ""
    type_:     str = ""
    desc:      str = ""
    money_in:  str = ""
    money_out: str = ""
    balance:   str = ""

    def has_date(self) -> bool:
        return bool(self.day and self.month)

    def complet(self) -> bool:
        return bool(self.day and self.month and self.year and self.balance)

    def vers_ligne(self) -> list[str]:
        date     = f"{self.day} {self.month} {self.year}".strip()
        desc     = self.desc.strip()
        merchant = normalize_merchant(desc)
        category = categorize(merchant, desc, self.type_)
        return [
            date, self.type_, self.money_in, self.money_out,
            self.balance, desc, merchant, category,
        ]

    def reset(self) -> None:
        self.__init__()  # type: ignore


def is_credit(t: Transaction) -> bool:
    type_low = t.type_.lower()
    desc_low = t.desc.lower()
    if any(k in type_low for k in CREDIT_TYPES):
        return True
    if "transfer" in type_low:
        return any(k in desc_low for k in ["deposit", "top", "inpayed", "direct debit"])
    return False


# ══════════════════════════════════════════════════════════════════════════════
#  EXTRACTION (identique à l'original)
# ══════════════════════════════════════════════════════════════════════════════

def extraire_transactions(chemin_pdf: Path, debug: bool = False) -> list[list[str]]:
    def dbg(msg: str) -> None:
        if debug:
            print(msg)

    transactions: list[list[str]] = []
    buf = Transaction()
    pending_amount: str = ""
    pending_is_out: bool = False

    def flush(raison: str = "") -> None:
        nonlocal pending_amount, pending_is_out
        if not buf.complet():
            dbg(f"  [SKIP-INCOMPLET raison={raison}] {buf}")
            buf.reset()
            pending_amount = ""
            return
        if pending_amount:
            if pending_is_out:
                buf.money_out = pending_amount
            else:
                buf.money_in = pending_amount
        if not buf.money_in and not buf.money_out and buf.balance:
            if is_credit(buf):
                buf.money_in = pending_amount
            else:
                buf.money_out = pending_amount
        transactions.append(buf.vers_ligne())
        dbg(f"  [FLUSH {raison}] {buf.vers_ligne()}")
        buf.reset()
        pending_amount = ""
        pending_is_out = False

    with pdfplumber.open(chemin_pdf) as pdf:
        for num_page, page in enumerate(pdf.pages, start=1):
            dbg(f"\n{'='*50} PAGE {num_page}")
            words = page.extract_words()

            lignes_y: dict[float, list[dict]] = {}
            for w in words:
                y = round(w["top"], 1)
                y_key = next((k for k in lignes_y if abs(k - y) <= 2), y)
                lignes_y.setdefault(y_key, []).append(w)

            for y_key in sorted(lignes_y.keys()):
                if num_page == 1 and y_key < SKIP_Y_MAX:
                    continue
                if y_key > SKIP_Y_MIN_FOOTER:
                    continue

                mots = sorted(lignes_y[y_key], key=lambda w: w["x0"])
                dbg(f"\n  [Y={y_key:.1f}] " +
                    " | ".join(f"{w['text']}@{w['x0']:.0f}" for w in mots))

                for w in mots:
                    x   = w["x0"]
                    txt = w["text"]

                    if RE_YEAR.match(txt) and in_zone(x, X_YEAR):
                        if buf.has_date() and not buf.year:
                            buf.year = txt
                            flush("YEAR")
                        continue
                    if RE_DAY.match(txt) and in_zone(x, X_DAY):
                        buf.day = txt
                        continue
                    if RE_MONTH.match(txt) and in_zone(x, X_DAY):
                        buf.month = txt
                        continue
                    if in_zone(x, X_TYPE):
                        buf.type_ = (buf.type_ + " " + txt).strip()
                        continue
                    if in_zone(x, X_MONEY_IN) and RE_AMOUNT.match(txt):
                        buf.money_in = txt
                        continue
                    if in_zone(x, X_MONEY_OUT) and RE_AMOUNT.match(txt):
                        buf.money_out = txt
                        continue
                    if in_zone(x, X_BALANCE) and RE_AMOUNT.match(txt):
                        buf.balance = txt
                        continue
                    if in_zone(x, X_DESC) or x >= 146:
                        buf.desc = (buf.desc + " " + txt).strip()
                        continue

    if buf.has_date():
        if not buf.year:
            buf.year = "2026"
        flush("EOF")

    logger.info("%d transactions extraites du PDF", len(transactions))
    return transactions


# ══════════════════════════════════════════════════════════════════════════════
#  DATES ET MONTANTS
# ══════════════════════════════════════════════════════════════════════════════

_MONTH_ORDER = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}
_MONTHS_ABBR = ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
                "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]


def parse_row_date(value: str) -> _date | None:
    """'5 Jan 2026' (format TR) ou '2026-01-05' -> date ; None si illisible."""
    s = (value or "").strip()
    if not s:
        return None
    parts = s.split()
    try:
        if len(parts) >= 3:
            mon = _MONTH_ORDER.get(parts[1][:3].capitalize())
            if mon:
                return _date(int(parts[2]), mon, int(parts[0]))
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", s):
            y, m, d = (int(x) for x in s.split("-"))
            return _date(y, m, d)
    except ValueError:
        return None
    return None


def format_row_date(d: _date) -> str:
    return f"{d.day} {_MONTHS_ABBR[d.month - 1]} {d.year}"


def eur_to_cents(value: str) -> int:
    """
    Montant texte -> centimes. Accepte '€12,34', '€1,234.56', '€1.234,56', '€1234,56', '12.5'.
    Le dernier séparateur suivi de 1-2 chiffres est le séparateur décimal.
    Chaîne vide ou illisible -> 0.
    """
    s = (value or "").replace("€", "").replace(" ", "").replace(" ", "").strip()
    if not s:
        return 0
    neg = s.startswith("-")
    s = s.lstrip("+-")
    m = re.fullmatch(r"([\d.,]*?)(?:[.,](\d{1,2}))?", s)
    if not m:
        return 0
    int_part = re.sub(r"[.,]", "", m.group(1) or "") or "0"
    if not int_part.isdigit():
        return 0
    dec = (m.group(2) or "0").ljust(2, "0")
    cents = int(int_part) * 100 + int(dec)
    return -cents if neg else cents


def cents_to_eur(cents: int) -> str:
    """Centimes -> '€1234,56' (format historique des lignes, signe ignoré)."""
    c = abs(int(cents))
    return f"€{c // 100},{c % 100:02d}"


def parseEur(value: str) -> float:
    """Parse un montant '€12,34' -> 12.34 (miroir de parseEur() côté JS)."""
    return eur_to_cents(value) / 100.0


# ══════════════════════════════════════════════════════════════════════════════
#  LIGNES : CSV, DOUBLONS, FUSION
# ══════════════════════════════════════════════════════════════════════════════

def normalize_row_width(row: list[str], width: int = len(COLNAMES)) -> list[str]:
    r = ["" if c is None else str(c) for c in row] + [""] * width
    return r[:width]


_normalize_row_width = normalize_row_width  # ancien nom


def read_csv_text(text: str) -> list[list[str]]:
    """CSV ';' (avec ou sans en-tête, ancien format à 8-10 colonnes) -> lignes COLNAMES."""
    rows = list(csv.reader(io.StringIO(text.lstrip("﻿")), delimiter=";"))
    if rows and rows[0] and rows[0][0].strip().upper() == "DATE":
        rows = rows[1:]
    return [normalize_row_width(r) for r in rows if any((c or "").strip() for c in r)]


def rows_to_csv_text(rows: list[list[str]]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, delimiter=";", lineterminator="\n")
    w.writerow(COLNAMES)
    w.writerows(normalize_row_width(r) for r in rows)
    return buf.getvalue()


def _content_key(row: list[str]) -> tuple:
    """
    Clé de contenu (sans solde, marchand, catégorie, TR_ID) : date, type, montants,
    description. Date et montants normalisés : '€1,234.56' (PDF) == '€1234,56' (synchro).
    """
    r = normalize_row_width(row)
    d = parse_row_date(r[0])
    return (
        "content",
        d.isoformat() if d else r[0].strip().lower(),
        r[1].strip().lower(),
        eur_to_cents(r[2]),
        eur_to_cents(r[3]),
        " ".join(r[5].split()).lower(),
    )


class _DedupTracker:
    """
    Suit les transactions déjà vues pour détecter les doublons lors d'une fusion.

    - trids : un événement TR (TR_ID) n'est jamais ajouté deux fois ;
    - legacy_content : contenu des lignes SANS TR_ID (import PDF, vieilles synchros) ;
      une nouvelle ligne avec TR_ID qui correspond à l'une d'elles est un doublon ;
    - any_content : contenu de toutes les lignes ; une nouvelle ligne SANS TR_ID
      (réimport PDF) qui y correspond est un doublon.

    Deux lignes avec des TR_ID distincts et le même contenu (deux virements identiques
    le même jour) restent distinctes.
    """

    def __init__(self) -> None:
        self.trids: set[str] = set()
        self.legacy_content: set[tuple] = set()
        self.any_content: set[tuple] = set()

    def add(self, row: list[str]) -> None:
        r = normalize_row_width(row)
        tid = r[8].strip()
        ck = _content_key(r)
        self.any_content.add(ck)
        if tid:
            self.trids.add(tid)
        else:
            self.legacy_content.add(ck)

    def is_duplicate(self, row: list[str]) -> bool:
        r = normalize_row_width(row)
        tid = r[8].strip()
        ck = _content_key(r)
        if tid:
            return tid in self.trids or ck in self.legacy_content
        return ck in self.any_content


def _date_sort_key(row: list[str]) -> tuple[int, int, int]:
    d = parse_row_date(row[0] if row else "")
    return (d.year, d.month, d.day) if d else (0, 0, 0)


def merge_rows(existing: list[list[str]], new: list[list[str]]) -> tuple[list[list[str]], int, int]:
    """Ajoute `new` à `existing` sans doublon. Retourne (lignes triées, ajoutées, ignorées)."""
    rows = [normalize_row_width(r) for r in existing]
    tracker = _DedupTracker()
    for r in rows:
        tracker.add(r)
    added = skipped = 0
    for r in new:
        r = normalize_row_width(r)
        r[10] = ""  # une ligne nouvelle n'a pas encore d'ID en base
        if tracker.is_duplicate(r):
            skipped += 1
            continue
        tracker.add(r)
        rows.append(r)
        added += 1
    rows.sort(key=_date_sort_key)
    return rows, added, skipped


def dedupe_rows(rows: list[list[str]]) -> tuple[list[list[str]], int]:
    """
    Supprime les doublons de contenu laissés par l'ancien bug de dédoublonnage.
    Dans un groupe au même contenu : s'il y a des lignes avec TR_ID, on garde une ligne
    par TR_ID et on retire celles sans TR_ID ; sinon on garde la première.
    Retourne (lignes gardées, nombre supprimé).
    """
    groups: dict[tuple, list[list[str]]] = {}
    for r in (normalize_row_width(x) for x in rows):
        groups.setdefault(_content_key(r), []).append(r)
    kept: list[list[str]] = []
    removed = 0
    for grp in groups.values():
        with_id = [r for r in grp if r[8].strip()]
        if not with_id:
            kept.append(grp[0])
            removed += len(grp) - 1
            continue
        seen: set[str] = set()
        for r in with_id:
            if r[8].strip() in seen:
                removed += 1
            else:
                seen.add(r[8].strip())
                kept.append(r)
        removed += len(grp) - len(with_id)
    kept.sort(key=_date_sort_key)
    return kept, removed


def recategorize_rows(
    rows: list[list[str]],
    user_known_merchants: dict[str, str] | None = None,
) -> list[list[str]]:
    """Recalcule MERCHANT et CATEGORY depuis DESCRIPTION et TYPE (règles actuelles)."""
    out: list[list[str]] = []
    for r in rows:
        r = normalize_row_width(r)
        merchant = normalize_merchant(r[5])
        r[6] = merchant
        r[7] = categorize(merchant, r[5], r[1], user_known_merchants=user_known_merchants)
        out.append(r)
    out.sort(key=_date_sort_key)
    return out


def category_exists(name: str) -> bool:
    return name in _get_category_config().get("categories", {})


# ══════════════════════════════════════════════════════════════════════════════
#  GESTION DES TRANSACTIONS ANNULÉES / INTERNES
# ══════════════════════════════════════════════════════════════════════════════

def _row_ordinal(row: list[str]) -> int | None:
    d = parse_row_date(row[0])
    return d.toordinal() if d else None


def detect_and_flag_cancellations(
    rows: list[list[str]],
    max_gap_days: int = 7,
) -> tuple[list[list[str]], int]:
    """
    Détecte les paires débit/crédit qui se neutralisent (carte annulée, remboursement)
    et marque les deux lignes STATUS="annulee".

    Règle : même MERCHANT (correspondance floue, >= 4 caractères), même montant exact,
    écart <= max_gap_days, une ligne en MONEY OUT et une en MONEY IN.
    Ne touche JAMAIS une ligne dont le STATUS est déjà posé (choix sticky).
    Retourne (lignes, nombre de paires détectées).
    """
    rows = [normalize_row_width(r) for r in rows]
    debits, credits = [], []
    for idx, r in enumerate(rows):
        if r[9].strip():
            continue
        merchant = r[6].strip().lower()
        ordinal = _row_ordinal(r)
        if not merchant or ordinal is None:
            continue
        out_amt = eur_to_cents(r[3])
        in_amt = eur_to_cents(r[2])
        if out_amt > 0:
            debits.append((idx, merchant, out_amt, ordinal))
        elif in_amt > 0:
            credits.append((idx, merchant, in_amt, ordinal))

    used_credits: set[int] = set()
    paired = 0
    for d_idx, d_merchant, d_amt, d_ord in debits:
        best = None
        for c_idx, c_merchant, c_amt, c_ord in credits:
            if c_idx in used_credits or c_amt != d_amt:
                continue
            shorter, longer = sorted((c_merchant, d_merchant), key=len)
            if not (c_merchant == d_merchant or (len(shorter) >= 4 and shorter in longer)):
                continue
            gap = abs(c_ord - d_ord)
            if gap > max_gap_days:
                continue
            if best is None or gap < best[1]:
                best = (c_idx, gap)
        if best is not None:
            used_credits.add(best[0])
            rows[d_idx][9] = STATUS_CANCELLED
            rows[best[0]][9] = STATUS_CANCELLED
            paired += 1
    return rows, paired


def flag_failed_payments(rows: list[list[str]]) -> tuple[list[list[str]], int]:
    """
    Marque STATUS="annulee" les sorties dont le libellé finit par un statut de paiement refusé
    ou interrompu (« Abgelehnt », « Abgebrochen »…) : aucun argent n'a quitté le compte.
    Ne touche JAMAIS une ligne dont le STATUS est déjà posé (choix sticky : remettre
    « active » à la main garde la ligne dans les dépenses).
    Retourne (lignes, nombre de lignes marquées).
    """
    rows = [normalize_row_width(r) for r in rows]
    flagged = 0
    for r in rows:
        if r[9].strip() or eur_to_cents(r[3]) <= 0:
            continue
        if is_failed_payment(r[5]):
            r[9] = STATUS_CANCELLED
            flagged += 1
    return rows, flagged


def find_row_index(
    rows: list[list[str]],
    *,
    row_id: str = "",
    tr_id: str = "",
    date_str: str = "",
    type_: str = "",
    money_in: str = "",
    money_out: str = "",
    description: str = "",
) -> int | None:
    """Retrouve une ligne : par ID en base, sinon TR_ID, sinon clé de contenu."""
    rows = [normalize_row_width(r) for r in rows]
    row_id = str(row_id or "").strip()
    if row_id:
        return next((i for i, r in enumerate(rows) if r[10].strip() == row_id), None)
    tr_id = (tr_id or "").strip()
    if tr_id:
        return next((i for i, r in enumerate(rows) if r[8].strip() == tr_id), None)
    target = _content_key([date_str, type_, money_in, money_out, "", description])
    return next((i for i, r in enumerate(rows) if _content_key(r) == target), None)


def build_manual_transaction_row(
    date_iso: str,
    direction: str,
    amount: float,
    description: str,
    category: str,
    status: str = STATUS_INTERNAL,
) -> list[str]:
    """Ligne saisie à la main. `date_iso` = 'YYYY-MM-DD', `direction` = 'in' | 'out'."""
    y, m, d = (int(x) for x in date_iso.split("-"))
    amt_str = cents_to_eur(round(abs(amount) * 100))
    return normalize_row_width([
        format_row_date(_date(y, m, d)), "Manual",
        amt_str if direction == "in" else "",
        amt_str if direction == "out" else "",
        "", description.strip(), normalize_merchant(description), category, "", status, "",
    ])
