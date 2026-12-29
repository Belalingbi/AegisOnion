# AegisOnion pour Android

Deux options sont disponibles pour utiliser **AegisOnion** sur **Android** :

## Option 1 — Application Android native durcie (`android/`)
Application Kotlin basée sur `AndroidX WebKit` avec :
- **4 modes isolés** : Standard (Shields), Conteneur Isolé, Anonyme (Tor via **Orbot** `socks5://127.0.0.1:9050`), Quarantaine (No-JS).
- **HTTPS-First** & `network_security_config.xml` (`usesCleartextTraffic="false"`).
- **Anti-MITM** (`SslErrorHandler.cancel()` strict), blocage des schémas dangereux (`javascript:`, `file:`, `content:`, `intent:`), blocage des trackers et fuite `.onion`.

### Compilation (Android Studio ou Gradle)
1. Ouvrez le dossier `android/` dans **Android Studio** (SDK 35, Java 17).
2. Compilez l'APK : `gradle assembleRelease` (ou **Build > Build APK(s)**).
3. Pour le **Mode Anonyme (Tor)**, installez et démarrez **[Orbot](https://orbot.app/)** sur votre appareil Android.

## Option 2 — Extension `CyberAnonymat Guard` (Manifest V3) sur Android
Vous pouvez charger le dossier `extension/` directement dans un navigateur Android compatible MV3 :
- **Kiwi Browser** ou **Microsoft Edge Canary** (Developer Mode > Load unpacked `extension/`).
- Associez-le avec **Orbot** pour le routage Tor.
