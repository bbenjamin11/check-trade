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

### Technique

- **Web Push + VAPID** avec `pywebpush` (comme Neuf Mètres) : aucun service tiers à part le
  service push du navigateur (Google FCM pour Chrome, transparent).
- Clés : `VAPID_PUBLIC_KEY`, `VAPID_PRIVATE_KEY`, `VAPID_SUBJECT` dans `.env` du VPS (posées par le
  workflow « Configurer les secrets »).
- Table `push_subscriptions` (endpoint, clés, appareil, date) ; une souscription qui répond 404/410
  est supprimée.
- Table `notifications_log` (type, date, envoyée ?) : sert à ne pas renvoyer la même alerte en boucle.
- Page Réglages : « Activer les notifications » + case par type + bouton « Envoyer un test ».
- Le texte d'une notification ne contient **pas de montant détaillé** (il s'affiche sur l'écran
  verrouillé) : « Bilan de novembre disponible », pas « 1 234 € chez Amazon ».

### Les notifications

| Type | Quand | Qui déclenche |
|---|---|---|
| **Synchro TR ancienne** | dernière synchro TR il y a > `SYNC_REMINDER_DAYS` jours (défaut 7), puis rappel tous les 3 j max | cron quotidien (`scripts/daily.py`) |
| **Déploiement réussi** | l'appli démarre avec un `APP_VERSION` différent du précédent | au démarrage (`notify/startup.py`) |
| **Serveur démarré** | redémarrage sans nouvelle version (crash, reboot VPS) | au démarrage |
| **Serveur indisponible** | `/api/health` ne répond pas | workflow « Santé du VPS » (GitHub Actions, de l'extérieur) — mais il ne peut pas pousser si l'appli est morte → **e-mail GitHub** (échec du workflow) ou ntfy, voir §5 |
| **3 connexions ratées** | 3 échecs de mot de passe consécutifs (fenêtre 15 min) | `services/auth_service.py` |
| **Nouvel appareil connecté** | connexion réussie depuis un appareil inconnu | auth |
| **Budget dépassé** | catégorie ≥ 100 % (et 80 %) du budget du mois | après chaque import |
| **Bilan mensuel** | le 1er du mois | cron |
| **Lignes à classer** | > N lignes non classées après une synchro | après synchro |
| **Sauvegarde ratée** | la sauvegarde hors VPS a échoué | script de sauvegarde |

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
