# Données : du CSV chiffré à SQLite, et passage en mono-utilisateur

État au **07/12/2026** : **plan**, rien n'est codé. Ce document explique pourquoi on change, le
schéma cible, et comment migrer sans perdre une ligne.

Liens : [README.md](README.md) · [TODO.md](TODO.md) · [exploitation-securite.md](exploitation-securite.md)

---

## 1. Aujourd'hui

| Fichier | Contenu | Format |
|---|---|---|
| `data/users/<user>/Releve.csv` | toutes les transactions | CSV **chiffré** (Fernet, clé = PBKDF2(PIN, sel), en-tête `CTENC1`) |
| `data/users/<user>/known_merchants.json` | mes corrections marchand → catégorie | JSON clair |
| `data/users/<user>/last_tr_sync.json` | date du dernier événement TR synchronisé | JSON clair |
| `data/users/<user>/tr_balance.json` | solde espèces TR | JSON clair |
| `data/cathegorie.json` | règles par défaut (154 marchands, 23 catégories, ordre de priorité) | JSON clair, dans Git |

Colonnes du CSV (`parser.COLNAMES`) : `DATE, TYPE, MONEY IN, MONEY OUT, BALANCE, DESCRIPTION,
MERCHANT, CATEGORY, TR_ID, STATUS`.

### Problèmes

- **Le PIN est la clé** : PIN perdu = données perdues ; impossible d'ouvrir le fichier dans Excel,
  dans un script, ou de laisser Claude le contrôler sans le PIN.
- **Tout le fichier est relu / réécrit** à chaque modification (déchiffrer → modifier → rechiffrer).
- **Pas de requêtes** : chaque analyse (par mois, par catégorie, par marchand) est recodée en Python.
- **Multi-utilisateur inutile** : `data/users/<user>/`, `sanitize_user_id`, sessions par utilisateur…
  pour une seule personne.
- Les montants sont des **chaînes** (`"1.234,56 €"`), reparsées partout (`parseEur`).

## 2. Décisions

| Décision | Choix | Pourquoi |
|---|---|---|
| Stockage | **un fichier SQLite** `data/check-trade.db`, mode WAL | une seule base, SQL, outils standards, comme Neuf Mètres |
| Chiffrement au repos | **non** (en clair sur le VPS) | données personnelles mais pas critiques ; la protection est l'accès (2FA + HTTPS + VPS) et des **sauvegardes chiffrées** |
| Utilisateurs | **un seul** (moi). Plus de `user_id` dans le schéma | simplicité |
| Tests | base séparée `data/test.db` (variable `CHECKTRADE_DB`) + générateur de fausses données | ne jamais toucher la vraie base en test |
| Montants | **entiers en centimes** (`amount_cents`, négatif = dépense) | pas d'erreurs d'arrondi, sommes SQL directes |
| Dates | ISO `YYYY-MM-DD` (texte) | tri et `strftime` SQLite |
| Migrations | `db/migrations.py`, numérotées, `PRAGMA user_version` | même mécanisme que Neuf Mètres ; on ne modifie jamais une migration passée |
| Excel | export `.xlsx` / `.csv` à la demande (bouton + outil MCP) | Excel n'écrit pas dans la base : une seule source de vérité |

> **Ce qu'on accepte en passant en clair** : quelqu'un qui obtient un accès root au VPS, ou une copie
> de son disque, lit les transactions. C'est acceptable ici (pas de secret bancaire dans la base : ni
> IBAN complet, ni identifiant TR). Les sauvegardes, elles, **quittent** le VPS : elles sont chiffrées.

## 3. Schéma cible (v1)

```sql
-- Comptes : Trade Republic, Belfius (phase 2), espèces…
CREATE TABLE accounts (
  id          INTEGER PRIMARY KEY,
  code        TEXT NOT NULL UNIQUE,        -- 'tr', 'belfius'
  label       TEXT NOT NULL,               -- 'Trade Republic'
  currency    TEXT NOT NULL DEFAULT 'EUR'
);

CREATE TABLE categories (
  id          INTEGER PRIMARY KEY,
  name        TEXT NOT NULL UNIQUE,        -- '🛒 Alimentation / Courses'
  priority    INTEGER NOT NULL DEFAULT 100,
  is_expense  INTEGER NOT NULL DEFAULT 1,  -- 0 = virement interne / non-dépense
  budget_cents INTEGER                     -- budget mensuel optionnel
);

-- Règles marchand → catégorie (remplace known_merchants + cathegorie.json)
CREATE TABLE merchant_rules (
  id          INTEGER PRIMARY KEY,
  pattern     TEXT NOT NULL UNIQUE,        -- 'AMAZON', 'MOLLIE *DREAMBABY'
  match_type  TEXT NOT NULL DEFAULT 'contains',  -- contains | exact | regex
  category_id INTEGER NOT NULL REFERENCES categories(id),
  source      TEXT NOT NULL DEFAULT 'manual',    -- seed | manual | mcp
  created_at  TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE transactions (
  id            INTEGER PRIMARY KEY,
  account_id    INTEGER NOT NULL REFERENCES accounts(id),
  date          TEXT NOT NULL,             -- '2026-11-28'
  type          TEXT,                      -- 'Card Transaction', 'Transfer'…
  amount_cents  INTEGER NOT NULL,          -- -1299 = dépense de 12,99 €
  balance_cents INTEGER,
  description   TEXT NOT NULL,             -- texte brut de la banque
  merchant      TEXT,                      -- normalisé
  category_id   INTEGER REFERENCES categories(id),
  category_source TEXT,                    -- rule | manual | mcp | none
  status        TEXT NOT NULL DEFAULT 'active',  -- active | annulee | interne
  external_id   TEXT,                      -- TR_ID, ou id Belfius
  source        TEXT NOT NULL,             -- tr_sync | pdf | csv | manual
  note          TEXT,
  imported_at   TEXT NOT NULL DEFAULT (datetime('now')),
  UNIQUE (account_id, external_id)
);
CREATE INDEX tx_date      ON transactions(date);
CREATE INDEX tx_category  ON transactions(category_id);
CREATE INDEX tx_merchant  ON transactions(merchant);

-- Petits états clé/valeur : dernier sync TR, solde TR…
CREATE TABLE kv (
  key        TEXT PRIMARY KEY,
  value      TEXT NOT NULL,
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- Historique des imports (pour savoir d'où vient une ligne et annuler un import raté)
CREATE TABLE imports (
  id          INTEGER PRIMARY KEY,
  source      TEXT NOT NULL,     -- tr_sync | pdf | belfius_csv…
  started_at  TEXT NOT NULL,
  rows_added  INTEGER, rows_skipped INTEGER,
  detail      TEXT
);
```

Tables ajoutées plus tard par les autres chantiers (chacune dans sa migration) :

- `auth_attempts`, `auth_devices` — connexion + 2FA ([exploitation-securite.md](exploitation-securite.md))
- `push_subscriptions`, `notifications_log` — PWA ([application-smartphone.md](application-smartphone.md))
- `mcp_clients`, `mcp_tokens`, `mcp_audit` — connecteur IA ([connecteur-ia.md](connecteur-ia.md))
- `recurring` — dépenses récurrentes Belfius ([analyse-depenses.md](analyse-depenses.md))

### Dédoublonnage

- Ligne avec `external_id` (TR_ID) → `UNIQUE (account_id, external_id)`, `INSERT … ON CONFLICT DO NOTHING`.
- Ligne sans identifiant (PDF) → clé de contenu (date + montant + description normalisée) comme
  aujourd'hui (`parser._content_key`) ; une ligne PDF déjà présente via la synchro est ignorée.

### Vues utiles (lecture seule, pour Excel / Claude / l'appli)

```sql
CREATE VIEW v_expenses AS
SELECT t.*, c.name AS category, substr(t.date,1,7) AS month
FROM transactions t LEFT JOIN categories c ON c.id = t.category_id
WHERE t.status = 'active' AND t.amount_cents < 0 AND COALESCE(c.is_expense,1) = 1;

CREATE VIEW v_monthly_by_category AS
SELECT month, category, -SUM(amount_cents)/100.0 AS total_eur, COUNT(*) AS n
FROM v_expenses GROUP BY month, category;
```

## 4. Migration depuis le CSV chiffré

Script **une seule fois** : `scripts/migrate_csv_to_sqlite.py` (à écrire).

1. Arrêter l'appli (`docker compose stop app`) et **copier** `data/` (`cp -a data data.bak-AAAAMMJJ`).
2. Lancer le script avec le PIN (demandé au clavier, jamais en argument ni en variable d'environnement) :
   ```bash
   docker compose run --rm app python scripts/migrate_csv_to_sqlite.py --user <mon_user>
   ```
3. Le script :
   - déchiffre `data/users/<user>/Releve.csv` (réutilise `AuthService.decrypt_csv_bytes`) ;
   - crée la base, applique les migrations ;
   - importe `cathegorie.json` (catégories + règles `source='seed'`), puis `known_merchants.json`
     (règles `source='manual'`, prioritaires) ;
   - importe chaque ligne : montants → centimes, dates → ISO, `TR_ID` → `external_id`, `STATUS` gardé ;
   - importe `last_tr_sync.json` et `tr_balance.json` dans `kv` ;
   - **contrôle** : nombre de lignes, somme des entrées, somme des sorties, solde final — identiques
     entre CSV et base, sinon arrêt sans rien écrire.
4. Redémarrer l'appli sur SQLite, vérifier les totaux à l'écran.
5. Après 2-3 semaines sans souci : supprimer `data/users/` et `data.bak-*` (et le code de
   chiffrement CSV).

`scripts/export_plain_csv.py` existe déjà (export du CSV déchiffré) : il peut servir de première
étape ou de vérification croisée.

## 5. Contrôle qualité des données

Maintenant que les données sont lisibles, l'appli (et Claude via MCP) peut signaler :

| Contrôle | Règle |
|---|---|
| Non classé | `category_id IS NULL` ou catégorie « ❓ Divers » |
| Doublon probable | même jour, même montant, même marchand, `external_id` différent ou absent |
| Solde incohérent | `balance` précédent + montant ≠ `balance` (lignes TR qui en ont un) |
| Marchand mal normalisé | plusieurs `merchant` proches (`AMZN MKTP`, `AMAZON.FR`…) |
| Trou de synchro | aucune transaction depuis > N jours alors que j'utilise la carte |
| Montant inhabituel | dépense > 3× la médiane du marchand |

Une page **« Qualité »** et un outil MCP `get_data_issues` les listent ([connecteur-ia.md](connecteur-ia.md)).

## 6. Code impacté

| Fichier | Changement |
|---|---|
| `services/auth_service.py` | ne garde que l'auth (mot de passe + TOTP) ; le stockage part dans `db/` |
| `parser.py` | lecture/écriture CSV remplacées par `db/repository.py` ; parsing PDF et catégorisation conservés |
| `services/tr_sync_service.py` | écrit en base au lieu de fusionner un CSV |
| `controllers/api_controller.py` | `/load_releve` → requêtes SQL paginées / agrégées |
| nouveau `db/` | `connection.py` (une connexion par requête, `flask.g`, WAL), `migrations.py`, `repository.py` |
