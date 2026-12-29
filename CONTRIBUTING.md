# Contribuer à AegisOnion

Merci de votre intérêt pour **AegisOnion** ! Toute contribution visant à renforcer la sécurité, la confidentialité, les performances ou l'accessibilité du navigateur est la bienvenue.

## Règles de contribution sécurité

1. **Aucune primitive dangereuse :** pas d'`eval()`, pas de `new Function()`, pas d'`innerHTML` sur des données non fiables, pas de `nodeIntegration: true` ni de `sandbox: false`.
2. **Isolation stricte :** ne jamais partager d'état, de cookies ou de cache DNS entre les partitions `standard`, `container`, `anonymous` et `quarantine`.
3. **Validation obligatoire :** toute PR doit passer `npm test` et `npm run lint`.

## Processus

```bash
git checkout -b feat/ma-fonctionnalite
npm test
npm run lint
```

Pour toute question ou signalement sensible : `belalingbi@gmail.com` / `cyberanonymat@gmail.com`.
