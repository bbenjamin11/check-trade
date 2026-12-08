# Connecteur IA (serveur MCP) — Check Trade

État au **08/12/2026** : **en service** (OAuth + lecture + classement). Import des relevés Belfius
par Claude inclus. Reste : annulation groupée des classements. Modèle : le connecteur de Neuf Mètres
(`handball-dashboard/connecteur-ia.md`, `mcp_server/`), réduit à un seul utilisateur.

Objectif : depuis Claude (claude.ai, appli mobile, Claude Code), **fouiller mes dépenses en langage
naturel** et **m'aider à les classer** (Claude propose, je valide).

Liens : [README.md](README.md) · [TODO.md](TODO.md) · [analyse-depenses.md](analyse-depenses.md) ·
[exploitation-securite.md](exploitation-securite.md)

---

## 1. Ce que je fais

1. Claude → Réglages → Connecteurs → **Ajouter un connecteur personnalisé** →
   `https://trade-bernotti.duckdns.org/mcp`.
2. La page de connexion de Check Trade s'ouvre (identifiant + mot de passe), puis **« Autoriser Claude ? »**
   avec la liste de ce qu'il pourra lire / modifier.
3. Claude Code : `claude mcp add --transport http check-trade https://trade-bernotti.duckdns.org/mcp`.
4. Voir / révoquer : bouton **+** → **Connexions IA** (adresse à copier, connexions actives,
   activité récente, « Retirer »).

Exemples de questions :

- « Pourquoi j'ai dépensé plus en novembre qu'en moyenne ? »
- « Combien chez Amazon depuis janvier, mois par mois ? »
- « Liste-moi les transactions non classées et propose une catégorie pour chacune. »
- « Quels abonnements je paie encore ? »
- « Y a-t-il des doublons ou des données bizarres ? »

## 2. Outils

Principe (repris de Neuf Mètres) : **pas de SQL libre**, des outils précis qui reprennent les mêmes
règles que l'appli (dépense = montant < 0 hors annulée/interne/virement interne, « ❓ Divers » = non
classé, statuts de catégorie ±10 % / +25 %), donc les mêmes chiffres qu'à l'écran. Chaque réponse
porte `data_updated_at` (dernière synchro / dernière opération). Montants en euros dans les réponses,
centimes en base. Code : `mcp_server/tools.py`.

### Lecture

| Outil | Sortie |
|---|---|
| `get_overview` | point de départ : nombre d'opérations, période couverte, mois en cours vs moyenne, à classer, fraîcheur |
| `list_categories` | catégories existantes (noms exacts à réutiliser) avec dépense du mois et moyenne |
| `list_uncategorized` | marchands en Divers, groupés, triés par montant, avec exemples de libellés bruts ; paginé |
| `search_transactions` | période, texte (marchand/libellé, sans accents), catégorie, montant min/max, sens, `uncategorized_only` ; paginé |
| `get_spending_summary` | dépenses / revenus / net d'une période, par catégorie |
| `compare_periods` | période A vs B par catégorie (statut `down` / `stable` / `watch` / `rising_fast` / `new`) et par marchand |
| `get_monthly_trend` | série mensuelle (12 mois par défaut) d'une catégorie ou d'un marchand |
| `get_top_merchants` | marchands les plus coûteux d'une période, avec nombre de passages |
| `get_budgets` | budget vs dépensé du mois, rythme attendu au jour J, état, moyennes ; catégories sans budget avec leur moyenne (pour proposer) |
| `get_merchant_details` | un marchand : catégorie, règle, total, historique mensuel, dernières opérations |

### Écriture (classement)

| Outil | Effet | Garde-fou |
|---|---|---|
| `set_merchant_categories` | jusqu'à 50 règles marchand → catégorie, puis reclassement | `dry_run: true` par défaut : renvoie le nombre de lignes qui changeraient et leurs catégories actuelles ; Claude montre, je valide, il rappelle avec `dry_run: false`. Catégorie inconnue → erreur avec la liste valide (pas de création) |
| `set_transaction_status` | `active` / `annulee` / `interne` sur une ligne | — |
| `set_fixed_expense` | marchand compté (ou non) en dépense fixe, ou retour à la détection auto | — |
| `set_budgets` | budgets mensuels par catégorie (montant ou retrait) | `dry_run: true` par défaut : montre la proposition à côté de la moyenne 6 mois et du mois dernier |
| `import_transactions` | importe les lignes d'un relevé (Belfius PDF joint dans la conversation) sur le compte `belfius` | `dry_run: true` par défaut ; **refusé si solde initial + lignes ≠ solde final** au centime ; doublons (même compte, date, montant) ignorés ; avertissement si le solde initial ne suit pas le dernier solde connu ; catégorie proposée → règle seulement pour un marchand encore non classé ; `internal: true` pour les virements entre mes comptes. Annulable en bloc dans l'appli |

Pas d'outil de suppression, rien qui touche à Trade Republic (la synchro reste dans
l'appli, à cause du 2FA TR). Les règles créées par Claude sont marquées `merchant_rules.source = 'mcp'`
et chaque appel est noté dans `mcp_audit`.

**Plus tard** : classement d'une seule ligne sans règle, « annuler les classements MCP du jour ».

## 4. Aide au classement : comment ça se passe

Le classement ne demande **pas** d'appeler une API d'IA depuis le serveur : c'est Claude, côté
conversation, qui raisonne ; le serveur ne fait que fournir les données et appliquer mes choix.

Déroulé type :

1. Je demande : « Aide-moi à classer mes dépenses non classées. »
2. Claude appelle `list_uncategorized` → ex. `SUMUP *CE REPAIR SERVICE` (3 lignes, 189 €),
   `PAY*PATATUS` (2 lignes, 54 €)…
3. Pour chaque marchand, Claude **propose** une catégorie avec sa raison, ou **me pose la question**
   quand c'est ambigu (« `SARL CFS` : je ne sais pas ce que c'est — c'était quoi ? »).
4. Il appelle `set_merchant_categories` en `dry_run` pour montrer l'effet, je valide (« ok pour tout
   sauf le 3 »), il applique.

Option plus tard (pas au début) : une suggestion automatique **dans l'appli** (sans Claude) basée sur
les règles existantes (marchands proches, mots-clés) — sans IA externe.

## 4 bis. Import d'un relevé Belfius par Claude

Belfius ne propose **que des PDF**. Deux voies, pas exclusives :

1. **Parseur dans l'appli** (`parsers/belfius_pdf.py`) : déterministe, mais il faut caler les
   positions du PDF Belfius (comme pour TR) et le maintenir si Belfius change sa mise en page.
2. **Claude lit le PDF** (pièce jointe dans la conversation) et appelle `import_transactions` :
   - Claude extrait les lignes et les **classe au passage** (il connaît mes règles via `list_categories`) ;
   - `dry_run` d'abord : nombre de lignes, doublons, **total et solde final à comparer avec le bas du
     relevé** — si ça ne colle pas, rien n'est importé ;
   - je valide, il importe ; l'import a un identifiant (table `imports`) pour l'annuler en bloc.

**Fait (08/12/2026)** : voie 2. Je joins le PDF dans Claude, « importe ce relevé Belfius » → simulation
(totaux, contrôle des soldes, doublons, catégories) → je valide → import. Annulation : + → Connexions IA →
« Relevés importés par Claude » → Annuler.

Recommandation initiale : commencer par **la voie 2** (aucun code de parsing, utile tout de suite pour les
quelques relevés à rattraper) et n'écrire le parseur que si l'import devient mensuel et fastidieux.
Le contrôle du solde final rend la voie 2 fiable malgré l'extraction par IA.

## 5. Structure du code

```
mcp_server/
  __init__.py
  protocol.py    # JSON-RPC MCP (initialize, ping, tools/list, tools/call), quota, journal mcp_audit
  oauth.py       # clients, codes PKCE, jetons hachés, rotation, révocation
  registry.py    # décorateur @tool, validation des arguments (schéma JSON)
  tools.py       # outils de lecture et de classement
  routes.py      # blueprint : /.well-known/*, /oauth/*, /mcp, /api/mcp/connections
services/categorize_service.py  # simulate / apply (partagé avec /api/categorie)
db/migrations.py                # version 2 : tables mcp_*
tests/test_mcp.py
```

Règles : description d'outil en anglais avec un exemple, schéma JSON avec
`additionalProperties: false`, réponses compactes (pagination plutôt que 2 000 lignes).

## 6. Critères pour dire « ça marche »

- [ ] Ajout du connecteur dans claude.ai depuis mon téléphone, connexion avec mon mot de passe
- [ ] « Qu'est-ce qui a augmenté ce mois-ci ? » → réponse avec les mêmes chiffres que l'écran
- [ ] Session de classement : 20 marchands classés en < 5 min, tous visibles dans `mcp_audit`
- [ ] Révocation : Claude perd l'accès immédiatement
