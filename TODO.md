# À faire — Check Trade

Liste de suivi, par phase. Le détail (pourquoi, comment, fichiers) est dans le document cité entre
parenthèses ; ici on coche.

Règle : **keep it simple** — une phase terminée et en ligne avant de commencer la suivante.

Légende : *(moi)* = action manuelle de ma part (VPS, téléphone, comptes), pas du code.

---

## 🔥 Maintenant — mettre en ligne les phases 0 à 2

- [ ] *(moi)* Fusionner la branche dans `main` → déploiement automatique
- [ ] *(moi)* Sur le VPS, migrer les données ([donnees-sqlite.md](donnees-sqlite.md) §4) :
      copie de `data/`, `migrate_csv_to_sqlite.py --dry-run`, puis sans `--dry-run`
- [ ] *(moi)* `scripts/set_password.py` puis connexion depuis le téléphone (Chrome enregistre le mot de passe)
- [ ] *(moi)* Vérifier les totaux, une synchro TR, un import PDF
- [ ] *(moi)* Variable de dépôt `SITE_URL` (Settings → Secrets and variables → Actions → Variables)
      pour activer « Santé du VPS », une fois le HTTPS en place
- [ ] Dans 2-3 semaines : supprimer `data/users/` sur le VPS et la copie de sécurité

## Nouvelle interface (V1) ✅

([analyse-depenses.md](analyse-depenses.md) §0 — maquettes validées)

- [x] 4 onglets (Accueil, Dépenses, Analyse, À classer) + bouton « + » ; barre latérale sur ordinateur
- [x] `/api/data` (tout en JSON, un appel) et `/api/fixed` (dépenses fixes marquées à la main)
- [x] Analyse : période (ce mois / 3 / 12 mois) vs référence (mois précédent, moyenne 6 mois, an dernier),
      camembert, statut par catégorie (en baisse / maîtrisé / à surveiller / dérape), grille mois par mois,
      fixe vs variable, rythme du mois + projection, top marchands, entrées/sorties cumulées
- [x] Dépenses fixes : détection auto (même marchand ≥3 des 4 derniers mois, montant stable) + case « Dépense fixe »
- [x] Ancienne interface gardée sur `/ancien`
- [ ] *(moi)* Tester la V1 sur téléphone et ordinateur, puis supprimer `/ancien` (`views/static/legacy.html`)
- [ ] Catégorie pour une seule opération (aujourd'hui : règle par marchand ; `recategorize_rows` l'écraserait)
- [ ] Distinguer « fixe » (prêt, assurance) et « budget récurrent » (courses) dans la détection

## Phase 0 — Remettre à plat ✅

- [ ] *(moi)* **Passer le dépôt GitHub en privé** (données perso, journaux des workflows publics)
- [x] Nettoyer le code mort : `controllers/app.py`, `controllers/app_mvc.py`, `static/index.html`,
      `main.py`, `codex.json`, `models/` + `services/parse_service.py` (doublons de `parser.py`),
      tests et scripts liés à l'ancien CSV chiffré
- [x] Supprimer `ARCHITECTURE.md` et `README_MVC.md` (obsolètes)
- [x] pytest comme lanceur unique, tests réécrits (`tests/`)
- [x] `CLAUDE.md`

## Phase 1 — Déploiement fiable (GitHub Actions + Docker)

([exploitation-securite.md](exploitation-securite.md) §2-3)

- [x] `deploy.yml` : `concurrency`, `APP_VERSION`, copie de la base avant, `build --pull`, contrôle `/api/health`, prune
- [x] `Dockerfile` : `APP_VERSION`, `HEALTHCHECK`, 4 threads, timeout 180 s
- [x] `docker-compose.yml` : journaux plafonnés
- [x] `tests.yml` : pytest + build image + démarrage + pages
- [x] `vps-health.yml` (actif quand `SITE_URL` est définie)
- [x] `dependabot.yml`
- [ ] Utilisateur non-root dans l'image, `mem_limit` (à calibrer après une vraie synchro TR)
- [ ] Retirer Playwright / Chromium de l'image si la connexion TR v2 tient (plus de jeton WAF nécessaire, ~1 Go de moins)
- [ ] `vps-audit.yml` : audit en lecture seule (RAM, disque, conteneurs, nginx, certificats)
- [ ] `rollback.yml` + convention de tags `vX.Y.Z`
- [ ] nginx versionné : en-têtes de sécurité, `limit_req` sur `/api/auth`, installé par le déploiement
- [ ] logrotate pour `logs/`
- [ ] *(moi)* HTTPS actif sur `trade-bernotti.duckdns.org` (`deploy/setup-https.sh`)

- [x] Synchro TR : passage à la connexion web **v2** de Trade Republic (la v1 répond
      `400 MISSING_REQUIRED_HEADER`) : confirmation dans l'app TR (le site attend tout seul) ou code
      d'appli d'authentification ; messages d'erreur précis (statut HTTP, code TR)
- [ ] *(moi)* Valider une synchro réelle avec la v2

## Phase 2 — SQLite + mono-utilisateur ✅ (code)

([donnees-sqlite.md](donnees-sqlite.md))

- [x] `db/connection.py` (WAL, connexion par requête), `db/migrations.py` (`PRAGMA user_version`)
- [x] Migration 1 : `accounts`, `transactions`, `merchant_rules`, `kv`, `imports` + vues
- [x] `db/repository.py` : conversion lignes ↔ base, insertion sans doublon, pas de suppression implicite
- [x] Synchro TR, import PDF, catégories, statuts, saisie manuelle, dédoublonnage : sur la base
- [x] Dédoublonnage PDF ↔ synchro robuste aux formats de montant (`€1,234.56` = `€1234,56`)
- [x] `scripts/migrate_csv_to_sqlite.py` (PIN au clavier, `--dry-run`, contrôle des totaux, annulation si écart)
- [x] `scripts/backup_db.py` (copie cohérente, lancée à chaque déploiement)
- [x] Export CSV pour Excel (`/api/export.csv`)
- [x] Bouton « Exporter » dans l'interface (menu « + » / barre latérale)
- [ ] Générateur de fausses données pour une base de démo / captures (`scripts/`, à partir du jeu de test de la V1)
- [ ] Après la migration en prod : retirer `cryptography` de `requirements.txt` si plus rien ne s'en sert

## Phase 3 — Sécurité d'accès (simple)

([exploitation-securite.md](exploitation-securite.md) §4) — choix : identifiant + mot de passe
enregistrés par Chrome, **pas de double authentification** pour l'instant.

- [x] Identifiant + mot de passe (scrypt) en base — `scripts/set_password.py`
- [x] Session 30 jours, cookie sécurisé, déconnexion de tout en changeant le mot de passe
- [x] Blocage 15 min après 5 échecs, journal `AUTH_FAIL`
- [ ] CSP stricte, Chart.js copié en local (plus de CDN), en-têtes de sécurité
- [ ] fail2ban sur `AUTH_FAIL`
- [ ] Notification push après 3 échecs (phase 5)

## Phase 4 — Analyse des dépenses (le cœur du besoin)

([analyse-depenses.md](analyse-depenses.md))

- [x] Comparaison période / référence par catégorie (onglet Analyse) — reste : drill-down marchand, nouveaux marchands, fréquence vs panier
- [ ] Écran **« Ce qui augmente »** (détail) : période A vs B par catégorie → marchand → transactions ; nouveaux marchands ; fréquence vs panier
- [x] Écran **« À classer »** : marchands en Divers triés par montant, un choix par marchand, compteur global, onglet marchands récurrents
- [x] Écran **« Dépenses »** : recherche, filtres mois / catégorie / sens / annulées, fiche d'opération (catégorie, statut, fixe)
- [ ] Export du filtre courant, tri par colonne sur ordinateur
- [ ] « Divers » n'est plus le défaut : non classé = vide
- [ ] Règles regex (`SUMUP *`, `PAY*`, `MOLLIE *`) + regroupement des variantes de marchands
- [ ] Revoir les catégories (High-Tech vs Gadgets…) + note libre par transaction
- [x] Budgets mensuels par catégorie (kv `budgets`, `services/budget_service.py`) : carte « Budgets du mois » sur l'accueil
      (rythme au jour J, dépassé / en avance), écran + → Budgets (pré-rempli avec les moyennes), outils MCP
      `get_budgets` / `set_budgets` (Claude propose, je valide)
- [ ] Page **« Qualité »** : doublons probables, soldes incohérents, trous de synchro, montants inhabituels
- [x] Vue mobile (cartes au lieu du tableau)
- [x] Paiements refusés / interrompus (« Abgelehnt », « Abgebrochen ») passés en `annulee` automatiquement
- [x] Règle exacte du marchand prioritaire sur une règle floue plus longue (SumUp, « LA … »)

## Phase 5 — Smartphone : PWA + notifications

([application-smartphone.md](application-smartphone.md))

- [x] Manifeste + icônes (dont maskable, `scripts/make_icons.py`) + raccourcis (À classer, Analyse, Synchro TR)
- [x] Service worker (statique seulement, jamais `/api/*`) + page hors ligne
- [x] Page publique `/installer` (bouton d'installation, navigateur intégré, iPhone)
- [x] `notify/` : Web Push VAPID (sans pywebpush), `push_subscriptions`, `notifications_log` (migration 4)
- [x] + → Notifications : activer, choisir les types, « Envoyer un test »
- [x] Notifications : budget 80 % / dépassé, synchro TR > 7 j, à classer ≥ 10, bilan du mois, 3 mots de passe faux,
      nouvelle version / redémarrage
- [x] Tâche de fond dans gunicorn (`gunicorn.conf.py` → `notify/scheduler.py`, toutes les 15 min) au lieu d'un cron
- [x] Clé VAPID créée automatiquement par `deploy.yml`
- [ ] Notification « sauvegarde ratée » (avec la phase 7)
- [ ] *(moi)* Installer sur mon Android, tester chaque notification

## Phase 6 — Connecteur IA (MCP)

([connecteur-ia.md](connecteur-ia.md))

- [x] OAuth 2.1 + PKCE intégré (découverte, `/authorize` avec mon mot de passe, `/token`, `/register`, révocation)
- [x] Protocole MCP (Streamable HTTP, sans état) sur `/mcp`
- [x] Outils de lecture : `get_overview`, `list_categories`, `list_uncategorized`, `search_transactions`,
      `get_spending_summary`, `compare_periods`, `get_monthly_trend`, `get_top_merchants`, `get_merchant_details`
- [x] Outils d'écriture : `set_merchant_categories` (`dry_run` par défaut), `set_transaction_status`, `set_fixed_expense`
- [x] `mcp_audit` (chaque appel) + règles marquées `source = 'mcp'`
- [x] Bouton + → Connexions IA (adresse à copier, connexions, activité, retirer)
- [x] Tests `tests/test_mcp.py`
- [x] `import_transactions` (relevés Belfius lus par Claude, contrôle des soldes, doublons ignorés)
- [x] Annuler un import depuis l'appli (+ → Connexions IA)
- [ ] Classement d'une seule ligne (sans règle)
- [ ] « Annuler les classements MCP du jour »
- [ ] *(moi)* Ajouter le connecteur dans claude.ai + Claude Code ; première session de classement

## Phase 7 — Sauvegardes hors VPS

([exploitation-securite.md](exploitation-securite.md) §6)

- [x] Copie locale avant chaque déploiement (`data/backups/`, 10 dernières)
- [ ] Copie quotidienne → chiffrement `BACKUP_KEY` → Google Drive (rclone)
- [ ] Rétention 30 j + 12 mensuelles
- [ ] Workflows « Sauvegarde » et « Test de restauration »
- [ ] *(moi)* `BACKUP_KEY` dans mon gestionnaire de mots de passe

## Phase 8 — Belfius + récurrents

([analyse-depenses.md](analyse-depenses.md) §6, [connecteur-ia.md](connecteur-ia.md) §4 bis)
Belfius = **PDF uniquement** (pas d'export CSV).

- [x] Compte `belfius` (migration 3, `import_id` pour annuler un import) ; solde Belfius sur l'accueil, type « Belfius » sur chaque ligne
- [x] Filtre par compte dans Dépenses (affiché dès qu'il y a 2 comptes) + `account` dans `search_transactions`
- [x] Import par Claude via MCP (`import_transactions`, contrôle du solde final) — voie recommandée
- [ ] *(moi)* Fournir un ou deux relevés PDF Belfius pour le premier import
- [ ] Parseur PDF Belfius dans l'appli — seulement si l'import devient régulier
- [ ] Détection automatique des virements Belfius ↔ TR → `interne` (pour l'instant : Claude les marque `internal` à l'import)
- [ ] Catégories « charges fixes » (prêts, énergie, assurances, télécom)
- [ ] Table `recurring` + détection automatique + confirmation
- [ ] Lignes estimées pour les mois sans relevé (affichées à part, exclues par défaut)
- [x] Vue « charges fixes vs dépenses variables » (V1, sur les marchands TR ; Belfius à venir)

## Plus tard / idées

- [ ] Code Google Authenticator (TOTP) ou passkey en second facteur, si un jour utile
- [ ] Partage Android → Check Trade (envoyer un PDF de relevé)
- [ ] Revenus et taux d'épargne mensuel
- [ ] Positions / portefeuille Trade Republic (`pytr portfolio`)

---

## Docs à écrire / tenir à jour

- [x] README.md, TODO.md, CLAUDE.md
- [x] donnees-sqlite.md, analyse-depenses.md, application-smartphone.md, connecteur-ia.md, exploitation-securite.md
- [ ] SECURITY_NOTES.md : mettre à jour (déploiement VPS réel, chemins Linux, plus de CSV chiffré)
- [ ] code-uml.md (flux : synchro TR → base, import PDF, requête d'analyse)
