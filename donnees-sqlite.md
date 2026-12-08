# Données : du CSV chiffré à SQLite, et passage en mono-utilisateur

État au **07/12/2026** : **codé et testé** (`db/`, `scripts/migrate_csv_to_sqlite.py`,
`tests/test_repository.py`, `tests/test_migration.py`). Reste à **lancer la migration sur le VPS** (§4).

Liens : [README.md](README.md) · [TODO.md](TODO.md) · [exploitation-securite.md](exploitation-securite.md)

---

## 1. Avant

| Fichier | Contenu | Format |
|---|---|---|
| `data/users/<user>/Releve.csv` | toutes les transactions | CSV **chiffré** (Fernet, clé = PBKDF2(PIN, sel), en-tête `CTENC1`) |
| `data/users/<user>/known_merchants.json` | mes corrections marchand → catégorie | JSON clair |
| `data/users/<user>/last_tr_sync.json` | date du dernier événement TR synchronisé | JSON clair |
| `data/users/<user>/tr_balance.json` | solde espèces TR | JSON clair |
| `data/cathegorie.json` | règles par défaut (154 marchands, 23 catégories, ordre de priorité) | JSON clair, dans Git |

Problèmes : PIN perdu = données perdues ; impossible d'ouvrir le fichier ailleurs (Excel, script,
Claude) ; tout le fichier relu / rechiffré à chaque modification ; aucune requête ; un système
multi-utilisateur pour une seule personne ; montants en texte (`"€1,234.56"`) reparsés partout.

## 2. Décisions

| Décision | Choix | Pourquoi |
|---|---|---|
| Stockage | **un fichier SQLite** `data/check-trade.db` (variable `CHECKTRADE_DB` pour en changer), mode WAL | une base, du SQL, des outils standards, comme Neuf Mètres |
| Chiffrement au repos | **non** | données personnelles mais pas critiques ; protection = accès (mot de passe + HTTPS + VPS) et sauvegardes chiffrées hors VPS (phase 7) |
| Utilisateurs | **un seul** ; plus de `user_id` | simplicité |
| Montants | **centimes entiers** `amount_cents` (négatif = sortie) | sommes SQL exactes |
| Dates | ISO `YYYY-MM-DD` | tri et `strftime` |
| Catégorie | **texte** (nom de la catégorie) sur la transaction | les catégories restent définies dans `cathegorie.json` ; une table `categories` viendra avec les budgets |
| Migrations | `db/migrations.py`, `PRAGMA user_version`, appliquées au démarrage | on ajoute, on ne modifie jamais une migration livrée |
| Front | inchangé : `/api/load_releve` renvoie toujours le CSV (`parser.COLNAMES` + colonne `ID`) | le stockage a changé sans réécrire l'interface |
| Excel | `/api/export.csv` (`;`, UTF-8 avec BOM) | Excel lit, n'écrit pas : une seule source de vérité |

> **Ce qu'on accepte en passant en clair** : quelqu'un qui obtient un accès root au VPS, ou une copie
> de son disque, lit les transactions. Acceptable ici : ni IBAN complet ni identifiant TR dans la base.

## 3. Schéma (migrations 1 à 3)

| Table | Rôle |
|---|---|
| `accounts` | comptes : `tr` = Trade Republic, `belfius` = Belfius (migration 3, relevés importés par Claude) |
| `transactions` | une ligne par mouvement : `date`, `type`, `amount_cents`, `balance_cents`, `description`, `merchant`, `category`, `status` (`''` jamais évalué, `active` confirmée, `annulee`, `interne`), `external_id` (TR_ID, `UNIQUE` par compte), `source` (`tr_sync`, `pdf`, `manual`, `migration`, `mcp`), `note` (communication brute du relevé), `import_id` (migration 3 : import par lot, annulable en bloc) |
| `merchant_rules` | **mes** règles marchand (MAJUSCULES) → catégorie, prioritaires sur `cathegorie.json` |
| `kv` | petits états : `tr.last_sync`, `tr.balance`, `auth.username`, `auth.password_hash` |
| `imports` | historique des imports (source, lignes ajoutées / ignorées) ; migration 3 : `account_id` et `undone_at` pour les imports par lot |
| `mcp_*` | connecteur IA (migration 2) : clients OAuth, autorisations, codes, jetons hachés, journal `mcp_audit` |
| vues `v_transactions`, `v_expenses`, `v_monthly_by_category` | lecture directe (DB Browser, Claude, futures pages d'analyse) |

Le SQL exact est dans [`db/migrations.py`](db/migrations.py).

Exemple, dépenses par catégorie et par mois :

```sql
SELECT month, category, total_eur FROM v_monthly_by_category
WHERE month >= '2026-01' ORDER BY month, total_eur DESC;
```

### Comment le code s'en sert

Le code métier (`parser.py`) travaille sur des **lignes** au format `COLNAMES`
(`DATE … TR_ID, STATUS, ID`). `db/repository.py` convertit :

- `load_rows(account)` : base → lignes (avec `ID`) d'un compte ; `categorize_service.all_records()` : tous les comptes ;
- `save_rows(rows)` : ligne avec `ID` → mise à jour si changée ; sans `ID` → insertion (ignorée si
  son TR_ID existe) ; **aucune suppression** sauf `allow_delete=True` (nettoyage des doublons).

### Doublons

- Ligne avec TR_ID → jamais deux fois (`UNIQUE (account_id, external_id)` + `_DedupTracker`).
- Ligne sans TR_ID (PDF) → clé de contenu **normalisée** : date ISO + type + montants en centimes +
  description. Un même achat lu dans le PDF (`€1,234.56`) et reçu par la synchro (`€1234,56`) est
  donc reconnu.

## 4. Migration depuis le CSV chiffré (à faire une fois, sur le VPS)

Le script `scripts/migrate_csv_to_sqlite.py` demande **ton ancien PIN au clavier** (rien n'est stocké
ni journalisé), déchiffre, contrôle, importe, puis **relit la base et compare** (nombre de lignes,
total des entrées / sorties). Écart → import annulé. Les anciens fichiers ne sont pas touchés.

```bash
ssh vps-bernotti
cd /opt/check-trade
cp -a data ~/check-trade-data-avant-sqlite            # copie de sécurité
docker compose exec app python scripts/migrate_csv_to_sqlite.py --dry-run
docker compose exec app python scripts/migrate_csv_to_sqlite.py
docker compose exec app python scripts/set_password.py
```

1. `--dry-run` : affiche le nombre de lignes, les totaux par année et les éventuels problèmes, sans
   rien écrire. Comparer avec ce que montrait l'ancienne version.
2. Sans `--dry-run` : import réel. `--user <nom>` si plusieurs dossiers `data/users/*`. `--force`
   pour recommencer (remplace les transactions déjà en base).
3. `set_password.py` : identifiant + mot de passe du site.
4. Se connecter, vérifier les totaux à l'écran.
5. Après 2-3 semaines sans souci : supprimer `data/users/` et `~/check-trade-data-avant-sqlite`.

Avertissements possibles (non bloquants) : ligne avec entrée **et** sortie (seul le net est gardé),
TR_ID en double dans l'ancien CSV (un seul exemplaire gardé). Bloquant : date illisible → rien n'est
écrit, le script liste les lignes.

## 5. Contrôle qualité des données (à faire, phase 4)

| Contrôle | Règle |
|---|---|
| Non classé | catégorie vide ou « ❓ Divers » |
| Doublon probable | même jour, même montant, même marchand, TR_ID différent ou absent |
| Solde incohérent | solde précédent + montant ≠ solde (lignes PDF qui en ont un) |
| Marchand mal normalisé | variantes proches (`AMZN MKTP`, `AMAZON.FR`…) |
| Trou de synchro | aucune transaction depuis > N jours |
| Montant inhabituel | dépense > 3× la médiane du marchand |

Une page **« Qualité »** et un outil MCP `get_data_issues` les listeront ([connecteur-ia.md](connecteur-ia.md)).
