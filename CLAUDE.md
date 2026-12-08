# Check Trade — orientation pour Claude Code

Appli perso **mono-utilisateur** de suivi des dépenses (Trade Republic, puis Belfius). Flask +
SQLite (cible) + Docker sur le VPS partagé avec Neuf Mètres (`bbenjamin11/handball-dashboard`, même
stack et mêmes conventions : s'en inspirer avant d'inventer).

**Avant de coder, lire :**
1. [TODO.md](TODO.md) — phase en cours, ce qui est fait / à faire.
2. [README.md](README.md) — but du projet, architecture, lancer, déployer.
3. Le doc du chantier touché :
   [donnees-sqlite.md](donnees-sqlite.md) (stockage, schéma, migration),
   [analyse-depenses.md](analyse-depenses.md) (catégories, écrans),
   [application-smartphone.md](application-smartphone.md) (PWA, push),
   [connecteur-ia.md](connecteur-ia.md) (MCP),
   [exploitation-securite.md](exploitation-securite.md) (Docker, Actions, auth, sauvegardes),
   [SECURITY_NOTES.md](SECURITY_NOTES.md) (synchro `pytr`).

## Règles

- **Keep it simple** : stdlib d'abord, une dépendance seulement si elle évite beaucoup de code.
- **Dépôt public** (tant qu'il n'est pas passé en privé) : jamais de vraie donnée, relevé, base,
  capture avec montants, `.env` ou jeton dans Git ou dans un journal de workflow.
- Tests sur une base temporaire / `data/test.db`, **jamais** sur la vraie base.
- Identifiants Trade Republic : jamais écrits sur disque ni dans les logs.
- Mot de passe du site : défini uniquement sur le serveur (`scripts/set_password.py`), jamais par le web.
- gunicorn **1 worker** obligatoire (session `pytr` en RAM entre `/init` et `/verify`).
- Montants en **centimes entiers** en base, dates ISO.
- Migrations SQLite : on ajoute, on ne modifie jamais une migration passée.
- Tenir à jour le doc concerné + cocher [TODO.md](TODO.md) dans le même commit.
- Docs et messages en français ; descriptions d'outils MCP en anglais.

## Repères

- Entrée : `app.py` (config, base, blueprints `controllers/api_controller.py`, `controllers/web_controller.py`).
- Base : `db/connection.py` (`CHECKTRADE_DB`, WAL, `flask.g`), `db/migrations.py`, `db/repository.py`
  (lignes `parser.COLNAMES` ↔ SQLite ; `save_rows` ne supprime rien sans `allow_delete`).
- Métier : `parser.py` (PDF TR, marchands, catégories, `merge_rows`, `dedupe_rows`,
  `recategorize_rows`, annulations), règles par défaut `data/cathegorie.json` + mes règles en base.
- Auth : `services/auth_service.py` (un compte, scrypt, session 30 j) ; compte créé par `scripts/set_password.py`.
- Connecteur IA : `mcp_server/` (OAuth PKCE `oauth.py`, outils `tools.py` via `@tool`, routes `/mcp`,
  `/oauth/*`, `/.well-known/*`), classement partagé `services/categorize_service.py`.
- Notifications : `notify/` (`webpush.py` protocole, `push.py` abonnements + `notify_once`, `checks.py` règles,
  `scheduler.py` tâche de fond lancée par `gunicorn.conf.py`) ; clé VAPID créée par `deploy.yml`.
- Synchro TR : `services/tr_sync_service.py`, `services/tr_session_store.py`.
- Front : `views/static/index.html` (JS sans framework, données via `/api/data`, graphiques SVG/CSS) ; ancienne interface `legacy.html` sur `/ancien` (à supprimer).
- Tests : `python -m pytest -q` (base temporaire par test, `tests/conftest.py`).
- Déploiement : push `main` → `.github/workflows/deploy.yml` → SSH VPS `/opt/check-trade` → copie de la
  base → `docker compose build --pull && up -d` → contrôle `/api/health`.
