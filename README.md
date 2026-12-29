<p align="center">
  <img src="Logo-AegisOnion-Github%20n%C2%B01.png" alt="AegisOnion Logo" width="180" />
</p>

<h1 align="center">AegisOnion — Navigateur Web Universel, Sécurisé &amp; Anonyme</h1>

<p align="center">
  <strong>Ergonomie moderne • Isolation multi-profils • Shields actifs • Routage Tor Fail-Closed • Zéro télémétrie</strong>
</p>

---

## 🎯 Vision

**AegisOnion** (projet **CyberAnonymat**) est un navigateur web de bureau durci conçu pour offrir une navigation universelle, rapide et résiliente face aux cyberattaques, au pistage publicitaire, au fingerprinting et aux fuites réseau :

- **4 Modes de navigation strictement isolés** (aucun partage de cookies, cache, DNS ou stockage entre modes) :
  1. **Standard (Shields)** : Blocage actif des trackers, publicités, cryptomineurs, suppression des paramètres de tracking (`fbclid`, `utm_*`, `gclid`) et mise à niveau **HTTPS-First**.
  2. **Conteneur Isolé** : Chaque onglet Conteneur dispose de sa propre `StoragePartition` éphémère.
  3. **Anonyme (Tor)** : Routage **SOCKS5h Fail-Closed** (`127.0.0.1:9050` / `9150`, zéro fallback clair), résolution `.onion`, WebRTC bloqué (`disable_non_proxied_udp`), User-Agent normalisé et bouton **Nouvelle Identité** (`NEWNYM` + purge totale).
  4. **Quarantaine (No-JS)** : Mode lecture seule pour inspecter des liens suspects avec **JavaScript, WebAssembly et téléchargements totalement bloqués**.

---

## 🛡️ Durcissement & Cybersécurité

- **Sandboxing & Isolation stricte :** `sandbox: true`, `contextIsolation: true`, `nodeIntegration: false`, `webSecurity: true`, `allowRunningInsecureContent: false` sur tous les contextes.
- **Anti-fuite WebRTC & DNS :** `force-webrtc-ip-handling-policy=disable_non_proxied_udp`, blocage des domaines `.onion` hors Mode Anonyme.
- **Anti-Fingerprinting :** Protection Canvas 2D, masquage WebGL Vendor/Renderer, normalisation `hardwareConcurrency` / `deviceMemory`, blocage Battery API, `Global Privacy Control` activé.
- **Anti-MITM & CSP :** HTTPS-First, vérification TLS stricte, `X-Content-Type-Options: nosniff`, CSP stricte sur l'interface interne (`script-src 'self'; object-src 'none'`).
- **Zéro télémétrie :** Désactivation de Breakpad, AutofillServerCommunication, Topics/FLEDGE, pings et requêtes en arrière-plan.

---

## 🚀 Installation et Lancement (Windows, Linux, macOS & Android)

### Prérequis (Bureau : Windows / Linux / macOS)
- **Node.js** `>= 20` (testé sur `v25.8.1`)
- **Python** `>= 3.10` (optionnel, pour le Native Messaging Host)
- **Tor** (optionnel, requis uniquement pour le routage réseau du Mode Anonyme sur `127.0.0.1:9050` ou Tor Browser sur `127.0.0.1:9150`)

### Démarrage rapide (Windows, Linux, macOS)

```bash
git clone https://github.com/Belalingbi/AegisOnion.git
cd AegisOnion
npm install
npm start
```

> **Note Linux :** si le noyau désactive les *unprivileged user namespaces*, vous pouvez lancer avec `AEGISONION_NO_SANDBOX=1 npm start` (le sandbox reste activé par défaut partout ailleurs).

### Empaquetage / Installateurs (Windows, Linux, macOS)

```bash
npm run build:win    # Génère l'installateur NSIS (.exe) et version Portable dans dist/
npm run build:linux  # Génère AppImage et paquet .deb dans dist/
npm run build:mac    # Génère .dmg et .zip macOS dans dist/
```

### 📱 Android (`android/` & Extension MV3)
- **Application Android native durcie (`android/`)** : WebView durci en Kotlin (`usesCleartextTraffic="false"`, blocage trackers, `.onion` via **Orbot** SOCKS5 `127.0.0.1:9050`, Mode Quarantaine No-JS, rejet strict SSL/TLS). Voir [android/README.md](android/README.md).
- **Extension MV3 sur Android** : Chargez `extension/` dans **Kiwi Browser** ou **Microsoft Edge Canary** (Developer Mode) avec **Orbot**.

### Tests de sécurité & Audit

```bash
npm test
npm run lint
npm run audit:deps
```

---

## 🧩 Extension compagnon `CyberAnonymat Guard` (Manifest V3)

Le dossier `extension/` contient l'extension MV3 autonome (compatible Chromium/Chrome/Brave) :
- `manifest.json` : Permissions minimales (`declarativeNetRequest`, `storage`, `tabs`, `privacy`).
- `rules/blocklist_core.json` : Règles natives de blocage trackers/cryptomineurs.
- `content/anti_fingerprint.js` : Protection anti-empreinte au `document_start`.
- `native_host/host.py` : Hôte Native Messaging Python à schéma strict (`GET_CIRCUIT_STATUS`, `ROTATE_IDENTITY`, `SET_SECURITY_LEVEL`).

---

## 📤 Exporter vers GitHub (`Belalingbi`)

```bash
git init
git add .
git commit -m "feat: initial hardened release of AegisOnion browser & CyberAnonymat Guard"
git branch -M main
git remote add origin https://github.com/Belalingbi/AegisOnion.git
git push -u origin main
```

---

## 👤 Auteur & Contact

- **Belalingbi Steve** — *CyberAnonymat Project*
- **GitHub :** https://github.com/Belalingbi/
- **Emails :** `belalingbi@gmail.com` • `belalingbi@europe.com` • `cyberanonymat@gmail.com`
- **Licence :** [MIT](LICENSE)
