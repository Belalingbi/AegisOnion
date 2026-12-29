# Politique de Sécurité — AegisOnion

## Versions supportées

| Version | Supportée |
| ------- | --------- |
| 1.0.x   | ✅ Oui    |

## Signaler une vulnérabilité

La sécurité et l'anonymat des utilisateurs sont au cœur d'**AegisOnion**. Si vous découvrez une vulnérabilité (fuite DNS/WebRTC, contournement de sandbox, faille XSS/CSP, problème d'isolation de partition ou faille dans l'hôte Native Messaging), **merci de ne pas ouvrir d'issue publique**.

Contactez directement l'équipe de sécurité :
- **Email principal :** `belalingbi@gmail.com`
- **Email sécurité / anonymat :** `cyberanonymat@gmail.com`
- **Email alternatif :** `belalingbi@europe.com`
- **GitHub :** https://github.com/Belalingbi/

Nous accusons réception sous 48 heures et publions un correctif coordonné dès validation.

## Principes de durcissement appliqués

1. **Isolation stricte des processus :** `sandbox: true`, `contextIsolation: true`, `nodeIntegration: false`, `webSecurity: true` sur tous les contextes de rendu.
2. **Zéro fuite inter-modes :** Chaque mode (Standard, Conteneur, Anonyme Tor, Quarantaine) utilise une `StoragePartition` dédiée et isolée.
3. **Protection WebRTC :** Politique `disable_non_proxied_udp` forcée pour empêcher la fuite d'IP locale/publique.
4. **HTTPS-First & TLS strict :** Mise à niveau automatique HTTP → HTTPS et blocage des certificats invalides/auto-signés non approuvés.
5. **Mode Quarantaine :** Désactivation totale de JavaScript et WebAssembly pour l'inspection de liens suspects.
6. **Zéro télémétrie externe :** Aucune donnée de navigation ou diagnostic n'est envoyée vers un serveur tiers.
