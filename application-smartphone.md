# Check Trade sur smartphone : PWA, `/installer` et notifications push

État au **07/12/2026** : **plan**, rien n'est codé. Même approche que Neuf Mètres
(`handball-dashboard/application-smartphone.md`), simplifiée pour un seul utilisateur.

Liens : [README.md](README.md) · [TODO.md](TODO.md) · [exploitation-securite.md](exploitation-securite.md)

---

## 1. En bref

| Besoin | Solution | Où |
|---|---|---|
| Icône sur l'écran d'accueil, plein écran | **PWA** : manifeste + service worker | `/manifest.webmanifest`, `/sw.js` |
| Lien simple pour installer | page qui détecte le navigateur | `/installer` |
| Être prévenu (synchro, serveur, sécurité) | **Web Push** (VAPID), sans Firebase | `notify/`, page Réglages |

Cible : **Android + Chrome** (mon téléphone). iPhone non visé (fonctionnerait, iOS 16.4+, appli installée).

## 2. PWA

| Élément | Fichier | Remarque |
|---|---|---|
| Manifeste | `views/static/manifest.webmanifest` (servi à `/manifest.webmanifest`) | `name`, `short_name: "Check Trade"`, `display: standalone`, `start_url: "/?source=pwa"`, `theme_color`, icônes 192 / 512 + **maskable** |
| Service worker | `/sw.js` (servi **à la racine** pour couvrir tout le site) | ✅ en place : réseau d'abord pour les pages (hors ligne → `/offline`), icônes en cache ; **jamais** de cache des réponses `/api/*` (données perso) |
| Hors ligne | page `offline.html` (servie à `/offline`) « Pas de connexion — Réessayer » | ✅ |
| Raccourcis (appui long) | `shortcuts` du manifeste | ✅ « À classer » (`/?tab=todo`), « Analyse » (`/?tab=ana`), « Synchro TR » (`/?action=sync`) |
| Icônes | `views/static/icons/` | ✅ barres blanches sur fond bleu, générées par `scripts/make_icons.py` (192 / 512, maskable, apple-touch, favicon) |

Conditions pour que Chrome propose « Installer l'appli » : HTTPS ✅ (Let's Encrypt), manifeste
valide, service worker avec gestionnaire `fetch`.

### Sécurité de la PWA

- Le service worker ne met **aucune donnée financière** en cache : seulement le « squelette ».
- Session : cookie `Secure; HttpOnly; SameSite=Lax`, 30 jours (✅ en place). Identifiant et mot de
  passe enregistrés par le gestionnaire de mots de passe de Chrome.
- Tout déconnecter : changer le mot de passe (`scripts/set_password.py`) invalide toutes les sessions.

## 3. Page `/installer`

Aucun lien n'installe directement : c'est le navigateur qui installe. La page montre la bonne marche
à suivre (logique reprise de Neuf Mètres) :

| Cas | Affichage |
|---|---|
| Chrome / Edge / Samsung Internet | bouton **« Installer l'appli »** (`beforeinstallprompt`) |
| Navigateur intégré (Messenger, WhatsApp, Gmail…) | « Ouvre ce lien dans Chrome » + bouton copier |
| Déjà installée (`display-mode: standalone`) | « Check Trade est installée » |
| Autre | menu ⋮ → « Installer l'appli » / « Ajouter à l'écran d'accueil » |

La page `/installer` est **publique** (pas de données), le reste du site exige la connexion.

## 4. Notifications push

### Technique (en ligne)

- **Web Push + VAPID** sans dépendance : `notify/webpush.py` (repris de Neuf Mètres, `cryptography`
  seule, vérifié contre la RFC 8291). Aucun service tiers à part le service push du navigateur.
- Clé : `VAPID_PRIVATE_KEY` + `VAPID_SUBJECT` dans le `.env` du VPS, **créées automatiquement par
  `deploy.yml`** si absentes (jamais remplacées : tous les abonnements mourraient ; `.env` copié avant).
- Table `push_subscriptions` (migration 4 ; 5 appareils max ; 404/410 ou 5 échecs → retiré),
  `notifications_log` (`UNIQUE(kind, key)` : chaque alerte part une seule fois).
- Tâche de fond `notify/scheduler.py`, lancée par `gunicorn.conf.py` (1 worker) : annonce du démarrage
  puis règles (`notify/checks.py`) toutes les 15 min. Pas de cron.
- Appli : + → **Notifications** : activer sur cet appareil, test, un interrupteur par type, dernières envoyées.
- Les textes ne contiennent **pas de montant** (écran verrouillé).
- Tant qu'aucun appareil n'est abonné, rien n'est noté : les alertes en cours partent au premier abonnement.

### Les notifications

| Type (`kind`) | Quand | Clé (une fois par…) | Ouvre |
|---|---|---|---|
| `budget` | catégorie au-dessus de son budget ; ou ≥ 80 % plus vite que le mois ne passe | mois + catégorie + palier | Dépenses de la catégorie / accueil |
| `sync` | dernière synchro TR il y a ≥ `SYNC_REMINDER_DAYS` (7) jours, puis tous les 3 jours | date de synchro + vague | modale Synchro |
| `todo` | ≥ 10 dépenses en Divers | semaine | À classer |
| `monthly` | du 1er au 3 du mois, s'il y a des dépenses le mois précédent | mois | Analyse |
| `security` | 3e mot de passe faux, puis blocage (login web et page OAuth) | adresse IP + heure | — |
| `server` | démarrage avec une nouvelle `APP_VERSION` (titre = message du commit) ; sinon « redémarré » | version / minute | — |

**Serveur indisponible** : pas de push possible (l'appli est arrêtée) → e-mail GitHub du workflow
« Santé du VPS » (§5).

Pourquoi un **rappel** et pas une synchro automatique : Trade Republic exige un code 2FA reçu sur
l'app mobile à chaque connexion `pytr` ; une synchro sans moi est impossible (et déconnecterait
l'app TR). La notification ouvre directement la modale « Synchro TR ».

## 5. « Serveur indisponible » : le cas particulier

Une appli arrêtée ne peut pas envoyer sa propre alerte. Options, de la plus simple à la plus complète :

1. **Échec du workflow « Santé du VPS »** → e-mail automatique de GitHub. Zéro code. ✅ recommandé au départ.
2. Le workflow envoie lui-même un Web Push : il faudrait les clés VAPID et la souscription dans les
   secrets GitHub → plus complexe, pas pour l'instant.
3. Un service tiers (ntfy.sh, Healthchecks.io) : à éviter tant que (1) suffit.

## 6. Vérifications sur le téléphone (après mise en ligne)

- [ ] Chrome propose « Installer l'appli », icône correcte, ouverture plein écran
- [ ] Lien `/installer` envoyé par WhatsApp → message « Ouvre dans Chrome »
- [ ] Mode avion → page « Pas de connexion »
- [ ] Notification de test reçue, appli fermée
- [ ] Clic sur « Synchro TR ancienne » → ouvre la modale de synchro
- [ ] Aucune donnée visible après déconnexion (cache vidé)
