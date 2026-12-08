# Analyse des dépenses : catégories, « qu'est-ce qui augmente ? », Belfius

État au **07/12/2026** : la catégorisation par règles et les graphiques existent ; les écrans
d'analyse et le second compte sont à faire.

Liens : [README.md](README.md) · [TODO.md](TODO.md) · [donnees-sqlite.md](donnees-sqlite.md) ·
[connecteur-ia.md](connecteur-ia.md)

---

## 0. Interface V1 (en ligne)

Maquettes validées puis codées dans `views/static/index.html` (JS sans framework, graphiques en SVG/CSS) :

| Onglet | Contenu |
|---|---|
| Accueil | dépensé ce mois vs mois précédent au même jour, repère moyenne 6 mois, projection fin de mois ; solde TR, entrées, net ; « Ce qui augmente » (catégories vs moyenne 6 mois au même jour) ; 6 derniers mois (clic → Dépenses) ; fixes à venir |
| Dépenses | recherche, filtres (mois, catégorie, sens, annulées / internes), groupé par jour ; fiche : catégorie (= règle du marchand), statut, « dépense fixe » |
| Analyse | période **ce mois** (à date égale) / **3 mois** / **12 mois** complets, comparée au mois précédent, à la moyenne 6 mois ou à l'an dernier ; camembert ; statut par catégorie ; grille mois par mois ; fixe vs variable ; rythme du mois ; top marchands ; entrées / sorties cumulées |
| À classer | marchands en « ❓ Divers » triés par montant, un tap = règle ; onglet marchands récurrents (≥ 3 opérations) |
| + | synchro TR, import PDF, saisie manuelle, export CSV, nettoyage des doublons, ancienne interface, déconnexion |

**Statut d'une catégorie** (écart à la référence) : en baisse ≤ −10 % · maîtrisé ±10 % (ou < 10 €) ·
à surveiller +10 à +25 % · dérape > +25 %.

**Dépenses fixes** : un marchand est « fixe » s'il apparaît au moins 3 des 4 derniers mois complets
avec un total mensuel stable (écart max − min ≤ 50 % de la médiane), ou si je l'ai marqué à la main
(`kv['analysis.fixed']`, `/api/fixed` ; je peux aussi retirer un marchand détecté). Montant attendu =
médiane mensuelle ; « encore à payer » = attendu − déjà payé ce mois.

**Exclu des totaux** : statuts `annulee` / `interne` et catégorie « 🔄 Virement interne / Non-dépense ».

**Paiements refusés / interrompus** : Trade Republic garde dans l'historique un paiement carte refusé
(« Omlet Abgelehnt ») ou interrompu (« Amazon Abgebrochen ») avec son montant, alors que rien n'est
débité. `parser.flag_failed_payments` (appelé par `categorize_service.refresh`) les passe en `annulee`
si leur statut est encore vide ; le marchand est lu sans ce suffixe (même marchand que le vrai paiement).
Remettre « active » à la main les fait revenir dans les dépenses (statut sticky).

**Règles par marchand** : une règle au nom exact du marchand gagne toujours ; sinon correspondance
floue, la clé la plus longue d'abord, jamais pour un nom de 3 lettres ou moins (« LA » ≠ « LA CHAPELLE »).

## 1. La question de départ

> Mes dépenses ont augmenté. Où ? Courses, Amazon, gadgets, autre chose ? Et tout ce qui n'est pas
> classé, je ne le vois pas.

Donc trois écrans, dans cet ordre de priorité :

1. **Ce qui a augmenté** (comparaison de périodes).
2. **À classer** (non classés + « Divers »).
3. **Explorer** (liste filtrable / triable de toutes les transactions).

## 2. Catégories

23 catégories aujourd'hui (`data/cathegorie.json`), ex. 🛒 Alimentation / Courses, 🛍️ Amazon /
E-commerce, 💻 High-Tech, 🍕 Resto / Bar / Café, 📺 Streaming / IA / Abonnement, ❓ Divers,
🔄 Virement interne / Non-dépense.

### Comment une transaction est classée

1. **Règle manuelle** (`merchant_rules.source = 'manual'` ou `'mcp'`) — ce que j'ai décidé.
2. **Règle par défaut** (`source = 'seed'`, issue de `cathegorie.json`), dans l'ordre de `priority`.
3. Rien ne correspond → **non classée** (et non plus « Divers » par défaut : « Divers » devient un
   choix explicite, pas un fourre-tout silencieux).

`category_source` sur chaque transaction dit d'où vient la catégorie (`rule`, `manual`, `mcp`,
`none`) : une correction manuelle sur une ligne n'est jamais écrasée par une règle.

### Améliorations prévues

| | Amélioration |
|---|---|
| 🔜 | Découper les catégories trop larges : « 💻 High-Tech » vs « 🎮 Gadgets », « Amazon » par contenu impossible (le relevé ne dit pas ce qui a été acheté) → au moins une note libre par transaction |
| 🔜 | Sous-catégories ? **Non** au début : une note + un tag suffisent (keep it simple) |
| ✅ | Budget mensuel par catégorie (kv `budgets`, centimes) → carte « Budgets du mois » sur l'accueil : dépensé / budget, trait = où j'en serais à rythme régulier (budget × jour / jours du mois), état **dans le rythme** / **en avance** (> +10 % et ≥ 10 € au-dessus du rythme) / **dépassé**. Saisie : + → Budgets (repères moyenne 6 mois et mois dernier, bouton « pré-remplir avec mes moyennes »), ou Claude (`get_budgets`, `set_budgets` en `dry_run`). Limite : une dépense fixe payée en début de mois paraît « en avance » |
| ✅ | Notification si budget dépassé, ou 80 % atteints plus vite que le mois ne passe ([application-smartphone.md](application-smartphone.md) §4) |
| 🔜 | Règles par regex pour les marchands à préfixe variable (`SUMUP *…`, `PAY*…`, `MOLLIE *…`) |
| 🔜 | Normalisation marchands : regrouper les variantes (`AMZN MKTP`, `AMAZON.FR`, `AMAZON EU`) |

## 3. Écran « Ce qui augmente »

| Élément | Détail |
|---|---|
| Périodes | ce mois vs moyenne des 3 (ou 6, 12) mois précédents ; ou mois M vs M-12 |
| Par catégorie | tableau trié par **écart en €** décroissant : catégorie, période A, période B, écart €, écart % |
| Drill-down | clic sur une catégorie → mêmes colonnes **par marchand** → clic → les transactions |
| Nouveaux marchands | marchands jamais vus avant la période (souvent la vraie source d'une hausse) |
| Fréquence vs panier | pour une catégorie qui monte : plus de passages, ou un ticket moyen plus élevé ? |
| Graphe | barres empilées par mois (12 derniers mois), une couleur par catégorie |
| Exclusions | `status != 'active'` et catégories `is_expense = 0` (virements internes, investissements) exclues |

Exemple de requête (base de la vue) :

```sql
WITH a AS (SELECT category, SUM(-amount_cents) s FROM v_expenses
           WHERE month = :m GROUP BY category),
     b AS (SELECT category, SUM(-amount_cents)/3.0 s FROM v_expenses
           WHERE month BETWEEN :m_minus_3 AND :m_minus_1 GROUP BY category)
SELECT COALESCE(a.category,b.category) category,
       COALESCE(a.s,0)/100.0 ce_mois, COALESCE(b.s,0)/100.0 moyenne_3m,
       (COALESCE(a.s,0)-COALESCE(b.s,0))/100.0 ecart
FROM a FULL OUTER JOIN b USING(category)
ORDER BY ecart DESC;
```

(`FULL OUTER JOIN` existe depuis SQLite 3.39 — OK avec l'image `python:3.11-slim`.)

## 4. Écran « À classer »

- Liste des marchands **non classés ou en Divers**, groupés par marchand, triés par **montant total**
  (les plus gros d'abord : ce sont eux qui faussent l'analyse).
- Pour chaque marchand : nombre de lignes, total, dernière date, une ligne d'exemple.
- Choisir une catégorie → crée une règle (`merchant_rules`, `source='manual'`) et reclasse toutes les
  lignes concernées (comme l'actuel `/api/categorie` en lot).
- Option « seulement cette transaction » (pas de règle).
- Compteur visible partout : **« 37 transactions à classer (412 €) »**.
- Aide de Claude : voir [connecteur-ia.md](connecteur-ia.md) §4 (Claude propose, je valide).

## 5. Écran « Explorer »

- Tableau paginé côté serveur : date, compte, marchand, catégorie, montant, statut, note.
- Filtres : période, compte, catégorie, marchand (recherche), montant min/max, statut, non classés.
- Tri sur chaque colonne.
- Édition en ligne : catégorie, statut (annulée / interne), note.
- Bouton **Exporter** (filtre courant) → `.xlsx` ou `.csv`.
- Sur smartphone : cartes au lieu du tableau, filtres dans un panneau.

## 6. Second compte : Belfius (phase 2)

Belfius sert aux **prêts et factures périodiques** (charges fixes). Sans lui, l'analyse ne voit que
les dépenses « carte » de Trade Republic.

| Étape | Détail |
|---|---|
| Source | **PDF de relevé uniquement** (Belfius ne propose pas d'export CSV) |
| Import | 1) **Claude lit le PDF et l'envoie via MCP** (`import_transactions`, contrôle du solde final) — recommandé pour démarrer ; 2) parseur PDF dans l'appli si l'import devient régulier — [connecteur-ia.md](connecteur-ia.md) §4 bis |
| Compte | `accounts.code = 'belfius'`, chaque ligne porte son `account_id` |
| Virements entre comptes | Belfius → TR (ou l'inverse) = `status 'interne'`, détectés par montant + date ± 2 jours |
| Catégories | prêts, énergie, assurances, télécom… (catégories « fixes » à ajouter) |

### Récurrents extrapolés

Quand je n'ai pas tous les relevés Belfius :

- Table `recurring` : libellé, catégorie, montant, périodicité (mensuel / trimestriel / annuel),
  jour, date de début / fin, compte.
- Détection automatique depuis les relevés fournis : même bénéficiaire + montant stable + intervalle
  régulier → proposé comme récurrent, je confirme.
- Les mois sans relevé : lignes **estimées** (`source = 'estimated'`), affichées en pointillé /
  italique et exclues par défaut des totaux « réels » (case à cocher pour les inclure).
- Vue « Charges fixes vs dépenses variables » : ce qui est incompressible vs ce qui est pilotable.

## 7. Notifications liées à l'analyse

(Mécanisme dans [application-smartphone.md](application-smartphone.md).)

- Budget d'une catégorie dépassé (ou à 80 %).
- Bilan mensuel le 1er du mois : total, top 3 hausses, nombre de lignes à classer.
- Dépense inhabituelle (> 3× la médiane du marchand) — optionnel.
