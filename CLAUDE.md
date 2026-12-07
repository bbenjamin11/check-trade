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
- gunicorn **1 worker** obligatoire (session `pytr` en RAM entre `/init` et `/verify`).
- Montants en **centimes entiers** en base, dates ISO.
- Migrations SQLite : on ajoute, on ne modifie jamais une migration passée.
- Tenir à jour le doc concerné + cocher [TODO.md](TODO.md) dans le même commit.
- Docs et messages en français ; descriptions d'outils MCP en anglais.

## Repères

- Entrée : `app.py` (blueprints `controllers/api_controller.py`, `controllers/web_controller.py`).
- Front : `views/static/index.html` (le `static/index.html` racine est un doublon à supprimer).
- Parsing PDF + catégorisation : `parser.py`, `models/parsers/`, règles `data/cathegorie.json`.
- Synchro TR : `services/tr_sync_service.py`, `services/tr_session_store.py`.
- Auth actuelle (PIN = clé de chiffrement CSV, multi-user) : `services/auth_service.py` — **à remplacer** (phases 2-3).
- Déploiement : push `main` → `.github/workflows/deploy.yml` → SSH VPS `/opt/check-trade` → `docker compose`.
- Code mort à retirer : `controllers/app.py`, `controllers/app_mvc.py`, `main.py --old`.
