# Check Trade — suivi de mes dépenses

Application **perso, mono-utilisateur** pour comprendre **où part mon argent** : elle récupère mes
transactions Trade Republic (synchro `pytr` ou relevé PDF), les classe par catégorie et me montre
ce qui augmente, mois après mois. Hébergée sur mon VPS (le même que Neuf Mètres), installable sur mon
smartphone Android comme une application (PWA), et interrogeable depuis Claude via un serveur MCP.

> **État au 07/12/2026.** Ce README décrit la **cible** ; phases 0 à 2 codées (nettoyage, workflows,
> SQLite + connexion par mot de passe), migration des données à lancer sur le VPS. Ce qui existe déjà est marqué ✅, ce qui
> reste à faire 🔜 (détail et ordre dans [TODO.md](TODO.md)).

---

## 1. Pourquoi ce projet

Mes dépenses ont augmenté et je n'arrive pas à dire **où** :

- courses ? Amazon ? gadgets / high-tech ? restos ? abonnements ?
- et surtout : tout ce qui est **« ❓ Divers » ou non classé** est invisible.

L'objectif n'est pas de faire un logiciel de compta, mais de répondre vite à trois questions :

1. **Combien j'ai dépensé ce mois-ci, par catégorie ?**
2. **Qu'est-ce qui a augmenté par rapport aux mois précédents ?** (catégorie, puis marchand)
3. **Qu'est-ce qui n'est pas (bien) classé ?** → le classer en deux clics, ou demander à Claude.

### Principes

- **Keep it simple** : une seule personne, une seule base SQLite, un seul conteneur, la même stack
  que Neuf Mètres (Flask + SQLite + gunicorn + nginx + Docker + GitHub Actions).
- **Pas multi-utilisateur** : l'idée de plusieurs comptes était une fausse bonne idée. Un seul
  compte (moi). Une base de test séparée pour les essais.
- **Données en clair dans SQLite, mais protégées** : le CSV chiffré par PIN compliquait tout
  (Excel, analyse, contrôle des données). La protection passe par l'**accès** (identifiant + mot de
  passe enregistrés dans Chrome, HTTPS, VPS) et par des **sauvegardes chiffrées** — voir
  [exploitation-securite.md](exploitation-securite.md).
- **Aucun identifiant Trade Republic stocké** : numéro + PIN TR saisis à chaque synchro, en RAM
  seulement ([SECURITY_NOTES.md](SECURITY_NOTES.md)).

---

## 2. Fonctionnalités

| | Fonction | Détail |
|---|---|---|
| ✅ | Import relevé PDF Trade Republic | `parser.py` / `models/parsers/` (pdfplumber) |
| ✅ | Synchro directe Trade Republic | `pytr` en 2 étapes (numéro + PIN, puis code reçu sur l'app TR) |
| ✅ | Catégorisation automatique | règles marchands → catégorie (`data/cathegorie.json`) |
| ✅ | Re-catégoriser un marchand | une ou plusieurs lignes d'un coup, mémorisé pour la suite |
| ✅ | Dédoublonnage | par `TR_ID` (synchro) et par contenu (PDF) |
| ✅ | Transactions annulées / internes | statut `annulee` / `interne`, exclues des totaux |
| ✅ | Graphiques | Chart.js (répartition, évolution) |
| ✅ | **Base SQLite en clair** | `data/check-trade.db`, remplace `data/users/*/Releve.csv` chiffré (migration à lancer une fois) — [donnees-sqlite.md](donnees-sqlite.md) |
| ✅ | **Mono-utilisateur** | identifiant + mot de passe (haché scrypt), session 30 jours, blocage après 5 échecs |
| ✅ | **Export CSV** | `/api/export.csv`, ouvrable dans Excel |
| 🔜 | **Analyse « qu'est-ce qui augmente »** | comparaison de périodes, top hausses, non-classés — [analyse-depenses.md](analyse-depenses.md) |
| 🔜 | **PWA + `/installer`** | icône sur l'écran d'accueil Android — [application-smartphone.md](application-smartphone.md) |
| ✅ | **Notifications push** | budget dépassé, synchro TR à faire, à classer, bilan du mois, connexions ratées, nouvelle version — [application-smartphone.md](application-smartphone.md) §4 |
| ✅ | **Connecteur IA (MCP)** | fouiller les données depuis Claude, aide au classement (`/mcp`) — [connecteur-ia.md](connecteur-ia.md) |
| ✅ | **Compte Belfius** | relevés PDF (Belfius n'exporte pas en CSV) lus par Claude et importés via MCP (`import_transactions`, soldes contrôlés) ; récurrents extrapolés 🔜 |

---

## 3. Architecture

```
 Smartphone (PWA Chrome)        Claude (connecteur MCP)
          │ HTTPS                         │ HTTPS + OAuth
          ▼                               ▼
   nginx (VPS, 443, Let's Encrypt)  trade-bernotti.duckdns.org
          │ proxy → 127.0.0.1:5000
          ▼
 ┌─────────────── conteneur Docker « check-trade » ───────────────┐
 │ gunicorn (1 worker, threads)                                    │
 │  Flask app.py                                                   │
 │   ├─ controllers/  (routes web + API JSON)                      │
 │   ├─ services/     (auth, synchro TR)                           │
 │   ├─ parser.py     (PDF TR, marchands, catégories, doublons)    │
 │   ├─ db/           (SQLite : connexion, migrations, requêtes)   │
 │   ├─ notify/       (Web Push VAPID)            ✅               │
 │   └─ mcp_server/   (outils MCP + OAuth)        ✅               │
 └────────────┬────────────────────────────────────────────────────┘
              ▼
   data/check-trade.db (SQLite WAL, volume)  →  sauvegarde chiffrée hors VPS 🔜
```

| Élément | Choix | Pourquoi |
|---|---|---|
| Langage | Python 3.11 | déjà en place, `pytr` est en Python |
| Web | Flask + gunicorn | idem Neuf Mètres |
| Données | SQLite (WAL) | un fichier, requêtes SQL, ouvrable avec DB Browser / Excel (ODBC) / Claude |
| Front | Une page HTML + JS sans framework, graphiques en SVG/CSS (aucun CDN) | 4 onglets, mobile d'abord ; CSP stricte possible |
| Mobile | PWA (manifeste + service worker) + Web Push | pas de store, pas de Firebase |
| IA | serveur MCP intégré à Flask | même modèle que Neuf Mètres |
| Déploiement | Docker Compose sur le VPS, GitHub Actions → SSH | idem Neuf Mètres |
| Domaine | `trade-bernotti.duckdns.org` | déjà déclaré dans le script DuckDNS du VPS |

---

## 4. Lancer en local

```bash
python -m venv .venv
source .venv/bin/activate          # Windows : .venv\Scripts\activate
pip install -r requirements-dev.txt
cp .env.example .env               # puis remplir FLASK_SECRET_KEY ; COOKIE_SECURE=0 en local
python scripts/set_password.py     # identifiant + mot de passe (base data/check-trade.db)
flask --app app run --debug        # http://127.0.0.1:5000
```

Synchro TR en local : `playwright install chromium` (une fois), voir [SECURITY_NOTES.md](SECURITY_NOTES.md).

Tests :

```bash
python -m pytest
```

Avec Docker (comme en prod) :

```bash
docker compose up --build
```

> `CHECKTRADE_DB=data/test.db` fait tourner l'appli sur une autre base. Les tests utilisent
> toujours une base temporaire. Un générateur de fausses transactions reste à faire 🔜.

---

## 5. Déploiement (VPS)

Même principe que Neuf Mètres :

1. `git push` sur `main` → workflow **« Deploy to VPS »** (`.github/workflows/deploy.yml`).
2. Le workflow se connecte en SSH au VPS (secrets `VPS_HOST`, `VPS_USER`, `VPS_SSH_KEY`, `VPS_PORT`),
   copie la base (`scripts/backup_db.py` → `data/backups/`, 10 dernières), fait
   `git reset --hard origin/main` dans `/opt/check-trade`, `docker compose build --pull && up -d`,
   puis attend que `/api/health` réponde (sinon le workflow échoue → e-mail GitHub).
3. nginx (`deploy/nginx-check-trade.conf`) sert le site en HTTPS (`deploy/setup-https.sh`, Certbot).

Premier déploiement : `deploy/bootstrap-vps.sh` (une fois, en root).

Workflows prévus (détail dans [exploitation-securite.md](exploitation-securite.md)) :

| Workflow | Rôle | État |
|---|---|---|
| Deploy to VPS | push `main` : sauvegarde locale, build, démarrage, contrôle de santé, un seul à la fois | ✅ |
| Tests | pytest + build image + démarrage + pages en 200/401, sur chaque branche | ✅ |
| Santé du VPS | `/api/health` en HTTPS toutes les 30 min, échec → e-mail GitHub (actif quand la variable `SITE_URL` existe) | ✅ |
| Dependabot | propositions de mises à jour pip / Docker / Actions | ✅ |
| Sauvegarde | dump SQLite chiffré hors VPS, test de restauration | 🔜 |
| Configurer les secrets | pose `VAPID`, `BACKUP_KEY`… dans `.env` du VPS | 🔜 |
| Retour arrière | redéployer un tag `vX.Y.Z` | 🔜 |

### Versionner les déploiements

- Chaque image porte `APP_VERSION` (commit court) + titre du commit → visible dans `/api/health`
  (et plus tard dans la notification « Serveur démarré »).
- Les versions stables sont **taguées** `vX.Y.Z` ; le workflow « Retour arrière » redéploie un tag.

---

## 6. Données

| Donnée | Où | Dans Git ? |
|---|---|---|
| Transactions, catégories, règles | `data/check-trade.db` (SQLite) | ❌ jamais |
| Règles de catégories par défaut | `data/cathegorie.json` (graine initiale) | ✅ (pas de montant) |
| Identifiant + mot de passe (haché) | table `kv` de la base | ❌ jamais |
| Secrets (`FLASK_SECRET_KEY`, VAPID, `BACKUP_KEY`) | `.env` du VPS (`chmod 600`) | ❌ jamais |
| Copies locales de la base | `data/backups/` (10 dernières, faites à chaque déploiement) | ❌ jamais |
| Relevés PDF | uploadés, non conservés (ou `data/imports/`) | ❌ jamais |
| Logs | `logs/` (rotation) | ❌ |

> ⚠️ **Le dépôt GitHub `bbenjamin11/check-trade` est public.** Rien de personnel ne doit y entrer :
> ni relevé, ni CSV, ni base, ni capture d'écran avec de vrais montants, ni `.env`. Passer le dépôt en
> privé est recommandé (voir [TODO.md](TODO.md)).

Schéma et migration depuis le CSV chiffré : [donnees-sqlite.md](donnees-sqlite.md).

---

## 7. Documentation

| Document | Contenu |
|---|---|
| [TODO.md](TODO.md) | **toutes les tâches**, par phase, à cocher |
| [CLAUDE.md](CLAUDE.md) | orientation rapide pour Claude Code |
| [donnees-sqlite.md](donnees-sqlite.md) | passage CSV chiffré → SQLite, schéma, migrations, mono-utilisateur |
| [analyse-depenses.md](analyse-depenses.md) | catégories, écrans d'analyse, « ce qui augmente », Belfius, récurrents |
| [application-smartphone.md](application-smartphone.md) | PWA, `/installer`, notifications push |
| [connecteur-ia.md](connecteur-ia.md) | serveur MCP : outils, sécurité, aide au classement |
| [exploitation-securite.md](exploitation-securite.md) | Docker, GitHub Actions, VPS, connexion, sauvegardes, surveillance |
| [SECURITY_NOTES.md](SECURITY_NOTES.md) | modèle de menace de la synchro Trade Republic (`pytr`) |

---

## 8. Licence

Voir [LICENSE](LICENSE).
