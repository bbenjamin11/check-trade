# À faire — Check Trade

Liste de suivi, par phase, dans l'ordre où je compte avancer. Le détail (pourquoi, comment, fichiers)
est dans le document cité entre parenthèses ; ici on coche.

Règle : **keep it simple** — une phase terminée et en ligne avant de commencer la suivante.

Légende : *(moi)* = action manuelle de ma part (VPS, téléphone, comptes), pas du code.

---

## Phase 0 — Remettre à plat (préalable)

- [ ] *(moi)* **Passer le dépôt GitHub en privé** (données perso, journaux des workflows publics)
      ([exploitation-securite.md](exploitation-securite.md) §8)
- [ ] *(moi)* Vérifier sur le VPS : `/opt/check-trade` à jour, conteneur qui tourne, `.env` présent,
      nginx + certificat pour `trade-bernotti.duckdns.org`, mémoire libre
- [ ] *(moi)* Sauvegarder `data/` du VPS sur mon PC avant toute migration (`scp -r`)
- [ ] Nettoyer le code mort : `controllers/app.py` (legacy, 1 048 lignes), `controllers/app_mvc.py`,
      `static/index.html` (doublon de `views/static/index.html`), `main.py --old`, `codex.json`,
      `test_*.py` à la racine → `tests/`
- [ ] Fusionner / supprimer `ARCHITECTURE.md` et `README_MVC.md` (historique du refacto MVC, obsolètes)
- [ ] Choisir **un** lanceur de tests (pytest, déjà en dev) et faire passer les tests existants
- [ ] Ajouter `CLAUDE.md` à jour au fil des phases

## Phase 1 — Déploiement fiable (GitHub Actions + Docker)

([exploitation-securite.md](exploitation-securite.md) §2-3)

- [ ] `deploy.yml` : `concurrency`, `APP_VERSION` + titre du commit, `build --pull`, prune builder,
      contrôle `/api/health` après `up`, action SSH à jour
- [ ] `Dockerfile` : utilisateur non-root, `ARG APP_VERSION`, `HEALTHCHECK`, threads gunicorn
- [ ] `docker-compose.yml` : `mem_limit`, journaux plafonnés, `.env` en lecture seule
- [ ] `tests.yml` : pytest + build image + démarrage + pages en 200
- [ ] `vps-health.yml` : ping `/api/health` (cron), échec → e-mail GitHub
- [ ] `vps-audit.yml` : audit en lecture seule (RAM, disque, conteneurs, nginx, certificats)
- [ ] `rollback.yml` + convention de tags `vX.Y.Z`
- [ ] `dependabot.yml` (pip, docker, github-actions)
- [ ] nginx versionné : en-têtes de sécurité, `limit_req` sur `/api/auth`, installé par le déploiement
- [ ] logrotate pour `logs/`
- [ ] *(moi)* HTTPS actif sur `trade-bernotti.duckdns.org` (`deploy/setup-https.sh`)

## Phase 2 — SQLite + mono-utilisateur

([donnees-sqlite.md](donnees-sqlite.md))

- [ ] `db/connection.py` (WAL, une connexion par requête), `db/migrations.py` (`PRAGMA user_version`)
- [ ] Migration 1 : `accounts`, `categories`, `merchant_rules`, `transactions`, `kv`, `imports` + vues
- [ ] `db/repository.py` : insertion avec dédoublonnage (`external_id`, clé de contenu), lecture paginée, agrégats
- [ ] Brancher la synchro TR et l'import PDF sur la base (plus de CSV)
- [ ] `scripts/migrate_csv_to_sqlite.py` : déchiffre le CSV, importe, **contrôle des totaux**, n'écrit rien si écart
- [ ] Générateur de fausses données + base de test (`CHECKTRADE_DB=data/test.db`)
- [ ] Export `.xlsx` / `.csv` (bouton)
- [ ] *(moi)* Migration en prod : stop → copie `data/` → script → vérif des totaux à l'écran
- [ ] Après 2-3 semaines : supprimer `data/users/`, le chiffrement CSV, `sanitize_user_id`, etc.

## Phase 3 — Sécurité d'accès (mot de passe + 2FA)

([exploitation-securite.md](exploitation-securite.md) §4)

- [ ] Login mot de passe (scrypt, hash dans `.env`) — `scripts/set_password.py`
- [ ] TOTP (`pyotp`) + codes de secours — `scripts/setup_totp.py` (QR dans le terminal)
- [ ] Appareil de confiance 30 j (`auth_devices`, révocable depuis Réglages)
- [ ] Anti brute-force : 3 échecs → notif, 5 → blocage IP 15 min, 10/24 h → login bloqué
- [ ] Cookies sécurisés + CSRF sur les `POST`
- [ ] CSP stricte, Chart.js copié en local (plus de CDN), `noindex`
- [ ] fail2ban sur les échecs de connexion
- [ ] *(moi)* Enregistrer le TOTP dans Aegis / Google Authenticator, ranger les codes de secours

## Phase 4 — Analyse des dépenses (le cœur du besoin)

([analyse-depenses.md](analyse-depenses.md))

- [ ] Écran **« Ce qui augmente »** : période A vs B par catégorie → marchand → transactions ; nouveaux marchands ; fréquence vs panier
- [ ] Écran **« À classer »** : marchands non classés / Divers triés par montant, classement en lot, compteur global
- [ ] Écran **« Explorer »** : tableau filtrable / triable / paginé, édition en ligne, export du filtre
- [ ] « Divers » n'est plus le défaut : non classé = `NULL`
- [ ] Règles regex (`SUMUP *`, `PAY*`, `MOLLIE *`) + regroupement des variantes de marchands
- [ ] Revoir les catégories (High-Tech vs Gadgets…) + note libre par transaction
- [ ] Budgets mensuels par catégorie
- [ ] Page **« Qualité »** : doublons probables, soldes incohérents, trous de synchro, montants inhabituels
- [ ] Vue mobile (cartes au lieu du tableau)

## Phase 5 — Smartphone : PWA + notifications

([application-smartphone.md](application-smartphone.md))

- [ ] Manifeste + icônes (dont maskable) + raccourcis
- [ ] Service worker (statique seulement, jamais `/api/*`) + page hors ligne
- [ ] Page publique `/installer` (détection Chrome / navigateur intégré / déjà installée)
- [ ] `notify/` : Web Push VAPID (`pywebpush`), `push_subscriptions`, `notifications_log`
- [ ] Réglages : activer, choisir les types, « Envoyer un test »
- [ ] Notifications : synchro TR > 7 j, déploiement réussi, serveur démarré, 3 connexions ratées,
      nouvel appareil, sauvegarde ratée, budget dépassé, bilan mensuel, lignes à classer
- [ ] `scripts/daily.py` + cron sur le VPS
- [ ] Workflow « Configurer les secrets » (VAPID…)
- [ ] *(moi)* Installer sur mon Android, tester chaque notification (checklist §6 du doc)

## Phase 6 — Connecteur IA (MCP)

([connecteur-ia.md](connecteur-ia.md))

- [ ] OAuth 2.1 + PKCE intégré (découverte, `/authorize` avec mot de passe + TOTP, `/token`, `/register`, révocation)
- [ ] Protocole MCP (Streamable HTTP) sur `/mcp`
- [ ] Outils de lecture : `search_transactions`, `get_spending_summary`, `compare_periods`,
      `get_monthly_trend`, `get_top_merchants`, `list_categories`, `list_uncategorized`,
      `get_recurring`, `get_data_issues`, `get_sync_status`
- [ ] Outils d'écriture avec `dry_run` : `set_merchant_category`, `set_transaction_category`,
      `set_transaction_status`, `add_note`
- [ ] `mcp_audit` + « annuler les classements MCP » dans la page Qualité
- [ ] Page Réglages → Connexions IA (adresse à copier, révoquer)
- [ ] Tests `tests/test_mcp.py`
- [ ] *(moi)* Ajouter le connecteur dans claude.ai + Claude Code ; première session de classement

## Phase 7 — Sauvegardes

([exploitation-securite.md](exploitation-securite.md) §6) — à faire **dès la phase 2 en prod**
si possible, au plus tard ici.

- [ ] Script de sauvegarde : `.backup` SQLite → chiffrement `BACKUP_KEY` → Google Drive (rclone)
- [ ] Rétention 30 j + 12 mensuelles
- [ ] Workflows « Sauvegarde » et « Test de restauration »
- [ ] Sauvegarde automatique avant chaque migration de schéma
- [ ] *(moi)* `BACKUP_KEY` dans mon gestionnaire de mots de passe

## Phase 8 — Belfius + récurrents (deuxième temps)

([analyse-depenses.md](analyse-depenses.md) §6)

- [ ] *(moi)* Récupérer un export Belfius (CSV de préférence, sinon PDF) pour écrire le parseur
- [ ] Parseur Belfius (`models/parsers/belfius_*`), compte `belfius`
- [ ] Détection des virements Belfius ↔ TR → `interne`
- [ ] Catégories « charges fixes » (prêts, énergie, assurances, télécom)
- [ ] Table `recurring` + détection automatique + confirmation
- [ ] Lignes estimées pour les mois sans relevé (affichées à part, exclues par défaut)
- [ ] Vue « charges fixes vs dépenses variables »

## Plus tard / idées

- [ ] WebAuthn (empreinte du téléphone) en plus / à la place du TOTP
- [ ] Partage Android → Check Trade (envoyer un PDF de relevé depuis l'appli Belfius / Drive)
- [ ] Revenus et taux d'épargne mensuel
- [ ] Positions / portefeuille Trade Republic (hors dépenses, `pytr portfolio`)

---

## Docs à écrire / tenir à jour

- [x] README.md (cible du projet)
- [x] TODO.md (ce fichier)
- [x] CLAUDE.md (orientation Claude Code)
- [x] donnees-sqlite.md
- [x] analyse-depenses.md
- [x] application-smartphone.md
- [x] connecteur-ia.md
- [x] exploitation-securite.md
- [ ] SECURITY_NOTES.md : mettre à jour (déploiement VPS réel, chemins Linux, plus de CSV chiffré)
- [ ] code-uml.md (flux : synchro TR → base, import PDF, requête d'analyse) — quand le code de la phase 2 existe
