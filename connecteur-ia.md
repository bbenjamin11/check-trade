# Connecteur IA (serveur MCP) — Check Trade

État au **07/12/2026** : **plan**, rien n'est codé. Modèle : le connecteur de Neuf Mètres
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
4. Révoquer : Réglages → Connexions IA → « Retirer l'accès ».

Exemples de questions :

- « Pourquoi j'ai dépensé plus en novembre qu'en moyenne ? »
- « Combien chez Amazon depuis janvier, mois par mois ? »
- « Liste-moi les transactions non classées et propose une catégorie pour chacune. »
- « Quels abonnements je paie encore ? »
- « Y a-t-il des doublons ou des données bizarres ? »

## 2. Outils

Principe (repris de Neuf Mètres) : **pas de SQL libre**, des outils précis qui réutilisent les mêmes
calculs que l'appli (`db/repository.py`, `stats/`), donc les mêmes chiffres qu'à l'écran. Chaque
réponse porte `data_updated_at` (dernière synchro / import). Montants en euros (décimaux) dans les
réponses, centimes en base.

### Lecture

| Outil | Sortie |
|---|---|
| `search_transactions` | filtres : période, compte, catégorie, marchand (tolérant aux fautes), montant min/max, statut, `uncategorized_only` ; tri ; paginé |
| `get_spending_summary` | total dépenses / revenus / net pour une période, par catégorie (et par compte) |
| `compare_periods` | période A vs B : écart par catégorie puis par marchand, nouveaux marchands, fréquence vs panier moyen |
| `get_monthly_trend` | série mensuelle (12 mois par défaut) pour une catégorie ou un marchand |
| `get_top_merchants` | marchands les plus coûteux d'une période, avec nombre de passages |
| `list_categories` | catégories, budget, total du mois en cours |
| `list_uncategorized` | marchands non classés ou en Divers, groupés, triés par montant total, avec un exemple de description brute |
| `get_recurring` | dépenses récurrentes détectées (abonnements, prêts, factures) |
| `get_data_issues` | contrôles qualité ([donnees-sqlite.md](donnees-sqlite.md) §5) : doublons probables, soldes incohérents, marchands mal normalisés, trous de synchro |
| `get_sync_status` | date de dernière synchro TR / dernier import par compte, nombre de lignes |

### Écriture (classement)

| Outil | Effet | Garde-fou |
|---|---|---|
| `set_merchant_category` | crée/modifie une règle marchand → catégorie et reclasse les lignes concernées | renvoie **le nombre de lignes touchées** ; `dry_run: true` par défaut → Claude montre l'effet, je confirme, il rappelle avec `dry_run: false` |
| `set_transaction_category` | classe **une** ligne (sans règle) | — |
| `set_transaction_status` | `annulee` / `interne` / `active` | — |
| `add_note` | note libre sur une transaction | — |
| `import_transactions` | ajoute des lignes lues par Claude dans un relevé (Belfius PDF) : compte, date, montant, libellé, contrepartie | `dry_run: true` par défaut : renvoie les doublons détectés, les totaux et le solde final pour comparaison avec le relevé ; je valide avant l'import réel. Lignes marquées `source = 'mcp'` (annulables par import) |

Pas d'outil de suppression, pas d'outil qui touche à Trade Republic (la synchro reste manuelle, dans
l'appli, à cause du 2FA TR).

Toute écriture est notée dans `mcp_audit` (outil, arguments, lignes touchées, date) et marquée
`category_source = 'mcp'` / `merchant_rules.source = 'mcp'` : on peut retrouver et annuler ce que
Claude a classé (« annuler les classements MCP d'aujourd'hui » dans la page Qualité).

## 3. Sécurité

| Point | Règle |
|---|---|
| Authentification | **OAuth 2.1** avec PKCE, serveur d'autorisation = l'appli elle-même (comme Neuf Mètres) ; découverte `/.well-known/oauth-protected-resource` et `/.well-known/oauth-authorization-server` ; enregistrement dynamique des clients |
| Consentement | écran « Autoriser ? » après **identifiant + mot de passe** ; portées affichées : `read`, `write:categories`, `write:import` |
| Jetons | accès court (1 h), rafraîchissement 30 j, stockés **hachés** ; révocables |
| Portées | un client peut être limité à `read` (lecture seule) |
| Données envoyées | les réponses partent chez Anthropic (Claude) : c'est le prix du connecteur. Pas d'IBAN, pas d'identifiant TR dans la base, donc rien de tel ne peut sortir |
| Limite de débit | par client et par minute |
| Journal | `mcp_audit` : chaque appel (outil, durée, erreur), sans les réponses |
| Désactivation | variable `MCP_ENABLED=0` → `/mcp` répond 404 |

## 4. Aide au classement : comment ça se passe

Le classement ne demande **pas** d'appeler une API d'IA depuis le serveur : c'est Claude, côté
conversation, qui raisonne ; le serveur ne fait que fournir les données et appliquer mes choix.

Déroulé type :

1. Je demande : « Aide-moi à classer mes dépenses non classées. »
2. Claude appelle `list_uncategorized` → ex. `SUMUP *CE REPAIR SERVICE` (3 lignes, 189 €),
   `PAY*PATATUS` (2 lignes, 54 €)…
3. Pour chaque marchand, Claude **propose** une catégorie avec sa raison, ou **me pose la question**
   quand c'est ambigu (« `SARL CFS` : je ne sais pas ce que c'est — c'était quoi ? »).
4. Il appelle `set_merchant_category` en `dry_run` pour montrer l'effet, je valide (« ok pour tout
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

Recommandation : commencer par **la voie 2** (aucun code de parsing, utile tout de suite pour les
quelques relevés à rattraper) et n'écrire le parseur que si l'import devient mensuel et fastidieux.
Le contrôle du solde final rend la voie 2 fiable malgré l'extraction par IA.

## 5. Structure du code

```
mcp_server/
  __init__.py
  protocol.py    # JSON-RPC MCP (Streamable HTTP), initialize / tools/list / tools/call
  oauth.py       # métadonnées, /authorize, /token, /register, révocation
  registry.py    # Tool(name, description, schema, handler, scope)
  read_tools.py  # outils de lecture
  write_tools.py # outils de classement
  routes.py      # blueprint Flask /mcp + /.well-known/*
tests/test_mcp.py
```

Règles : description d'outil en anglais avec un exemple, schéma JSON avec
`additionalProperties: false`, réponses compactes (pagination plutôt que 2 000 lignes).

## 6. Critères pour dire « ça marche »

- [ ] Ajout du connecteur dans claude.ai depuis mon téléphone, connexion avec mon mot de passe
- [ ] « Qu'est-ce qui a augmenté ce mois-ci ? » → réponse avec les mêmes chiffres que l'écran
- [ ] Session de classement : 20 marchands classés en < 5 min, tous visibles dans `mcp_audit`
- [ ] Révocation : Claude perd l'accès immédiatement
