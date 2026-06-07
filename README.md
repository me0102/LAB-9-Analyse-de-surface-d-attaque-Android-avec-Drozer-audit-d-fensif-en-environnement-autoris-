# LAB-9-Analyse-de-surface-d-attaque-Android-avec-Drozer-audit-d-fensif-en-environnement-autoris-
# 🔐 Cartographie de la Surface d'Attaque Android — InsecureBankv2

> **Travaux Pratiques — Sécurité des Applications Mobiles**  
> Cadre d'analyse : Drozer Framework | Cible pédagogique : InsecureBankv2 (Android 8.1 / API 27)

---

## 📋 Vue d'ensemble

Ce dépôt documente une **mission d'audit défensif** conduite sur l'application intentionnellement vulnérable **InsecureBankv2**, dans un cadre strictement autorisé à visée pédagogique. L'objectif central est d'identifier et de qualifier l'ensemble des vecteurs d'attaque exposés par les composants Android de l'application, en s'appuyant sur le framework d'analyse **Drozer**.

L'audit couvre la totalité de la surface d'attaque applicative : activités exportées, fournisseurs de contenu, récepteurs de diffusion, services, configuration du manifeste et modèle de permissions. Chaque découverte est documentée avec ses preuves, son scénario d'exploitation, son score de risque et des recommandations de remédiation concrètes.

> ⚠️ **Avertissement éthique :** Toutes les manipulations décrites dans ce rapport ont été réalisées dans un environnement de test isolé sur une application conçue à des fins d'apprentissage. Reproduire ces techniques sur des applications réelles sans autorisation explicite constitue une infraction pénale.

---

## 🗂️ Organisation du dépôt

```
audit-insecurebankv2/
│
├── README.md                         ← Ce document (vue d'ensemble)
├── rapport_final.md                  ← Rapport d'audit complet et détaillé
├── triage.csv                        ← Matrice de criticité des vulnérabilités
│
├── preuves/
│   ├── activities/
│   │   ├── exported_activities.txt   ← Sortie brute Drozer (activités)
│   │   └── activity_risks.md         ← Analyse de risque par activité
│   ├── services/
│   │   ├── exported_services.txt     ← Sortie brute Drozer (services)
│   │   └── service_risks.md          ← Analyse de risque (surface nulle)
│   ├── receivers/
│   │   ├── exported_receivers.txt    ← Sortie brute Drozer (receivers)
│   │   └── receiver_risks.md         ← Analyse de risque du broadcast receiver
│   ├── providers/
│   │   ├── exported_providers.txt    ← Sortie brute Drozer (providers)
│   │   └── provider_risks.md         ← Analyse de risque du content provider
│   └── manifest/
│       └── manifest_analysis.md      ← Analyse des flags et permissions du manifeste
│
└── annexes/
    ├── index_captures.md             ← Index descriptif des captures d'écran
    └── captures/                     ← 14 captures Drozer (preuves visuelles)
        ├── 01_drozer_help.png
        ├── 02_drozer_agent_ON.png
        ├── 03_adb_forward.png
        ├── 04_drozer_console_connect.png
        ├── 05_drozer_list_modules.png
        ├── 06_device_info.png
        ├── 07_package_list.png
        ├── 08_package_info_permissions.png
        ├── 09_activity_info.png
        ├── 10_service_broadcast_provider_info.png
        ├── 11_manifest_part1.png
        ├── 12_manifest_part2.png
        ├── 13_scanner_provider_finduris.png
        └── 14_app_provider_finduri.png
```

---

## 📱 Cible auditée

| Attribut | Détail |
|---|---|
| Nom de l'application | InsecureBankv2 |
| Identifiant du paquet | `com.android.insecurebankv2` |
| Version | 1.0 |
| SDK ciblé | 22 (Android 5.1 — Lollipop) |
| SDK minimum supporté | 15 (Android 4.0.3 — Ice Cream Sandwich) |
| UID système attribué | 10080 |
| Nature | Application bancaire volontairement vulnérable (lab) |

---

## 🖥️ Environnement technique

| Composant | Configuration |
|---|---|
| Type de plateforme | Émulateur Android SDK (architecture x86) |
| Version du système | Android 8.1.0 — Oreo |
| Niveau d'API | 27 |
| Fabricant émulé | Google |
| Outil d'audit principal | Drozer Framework v2.x |
| Port de communication | 31415 (TCP — forwarding ADB) |

**Initialisation de l'environnement Drozer :**
```bash
# Étape 1 — Redirection du port via ADB
adb forward tcp:31415 tcp:31415

# Étape 2 — Ouverture de la session d'analyse
drozer console connect
```

---

## 📊 Synthèse des risques identifiés

| Niveau de criticité | Nombre de findings |
|---|---|
| 🔴 **Critique** | 4 |
| 🟠 **Élevé** | 3 |
| 🟡 **Moyen** | 2 |
| 🟢 **Faible** | 1 |
| **Total** | **10** |

---

## 🔍 Principales vulnérabilités détectées

### 1. Activités internes accessibles sans authentification — 🔴 CRITIQUE

Quatre activités sensibles (`PostLogin`, `DoTransfer`, `ChangePassword`, `ViewStatement`) sont déclarées exportées dans le manifeste **sans aucune permission requise**. N'importe quelle application présente sur l'appareil peut les invoquer directement via un `Intent` explicite, court-circuitant intégralement la logique d'authentification.

**Impact opérationnel :** exécution de virements frauduleux, réinitialisation de mot de passe, lecture de l'historique bancaire — sans disposer d'un seul identifiant valide.

**Correction recommandée :**
```xml
<activity android:name=".PostLogin"      android:exported="false"/>
<activity android:name=".DoTransfer"     android:exported="false"/>
<activity android:name=".ChangePassword" android:exported="false"/>
<activity android:name=".ViewStatement"  android:exported="false"/>
```

---

### 2. Fournisseur de contenu sans contrôle d'accès — 🔴 CRITIQUE

Le composant `TrackUserContentProvider` est exposé publiquement avec des permissions de lecture **et** d'écriture à `null`. L'URI `content://com.android.insecurebankv2.TrackUserContentProvider/trackerusers` est librement interrogeable par toute application tierce, permettant la consultation, la modification ou la suppression des données utilisateur enregistrées.

**Score CVSS estimé : 9.1**

---

### 3. Récepteur de diffusion exploitable pour exfiltrer des credentials — 🟠 ÉLEVÉ

`MyBroadCastReceiver` écoute l'action `theBroadcast` sans vérification de l'origine. À réception d'un broadcast malveillant contenant un numéro de téléphone et un nouveau mot de passe, il transmet ces informations par SMS vers la destination indiquée — sans aucune confirmation de l'utilisateur.

**Score CVSS estimé : 8.4**

---

### 4. Modèle de permissions surdimensionné — 🟠 ÉLEVÉ

L'application déclare 12 permissions Android, dont plusieurs à haut risque (`SEND_SMS`, `READ_CALL_LOG`, `READ_PHONE_STATE`) sans justification fonctionnelle apparente. La permission `SEND_SMS` est directement exploitée par le vecteur d'exfiltration décrit ci-dessus.

---

### 5. Configuration obsolète et flags à risque — 🟡 MOYEN

| Paramètre | Valeur actuelle | Risque associé |
|---|---|---|
| `targetSdkVersion` | 22 (2015) | Protections de sécurité modernes inactives |
| `minSdkVersion` | 15 (2012) | Surface d'attaque étendue à des OS anciens |
| `android:allowBackup` | `true` (implicite) | Extraction des données via `adb backup` sans root |
| `android:debuggable` | `true` | Attachement d'un débogueur externe possible |

---

## 🗺️ Cartographie des composants exposés

| Composant | Catégorie | Exporté | Permission | Criticité |
|---|---|---|---|---|
| `LoginActivity` | Activity | ✅ Oui | `null` | 🟢 Faible |
| `PostLogin` | Activity | ✅ Oui | `null` | 🔴 Critique |
| `DoTransfer` | Activity | ✅ Oui | `null` | 🔴 Critique |
| `ChangePassword` | Activity | ✅ Oui | `null` | 🔴 Critique |
| `ViewStatement` | Activity | ✅ Oui | `null` | 🟠 Élevé |
| *(aucun service)* | Service | ❌ — | — | ✅ Nul |
| `MyBroadCastReceiver` | Receiver | ✅ Oui | `null` | 🟠 Élevé |
| `TrackUserContentProvider` | Provider | ✅ Oui | R: `null` / W: `null` | 🔴 Critique |

---

## 🛡️ Correspondances référentiels sécurité

| ID | Vulnérabilité | OWASP Mobile Top 10 | MASVS | CWE |
|---|---|---|---|---|
| V1 | Activités exportées sans contrôle d'accès | M1 – Improper Platform Usage | MSTG-PLATFORM-1 | CWE-926 |
| V2 | Fournisseur de contenu sans permissions | M2 – Insecure Data Storage | MSTG-STORAGE-6 | CWE-284 |
| V3 | Récepteur de diffusion non protégé | M1 – Improper Platform Usage | MSTG-PLATFORM-1 | CWE-925 |
| V4 | Permissions excessives déclarées | M9 – Reverse Engineering | MSTG-PLATFORM-2 | CWE-250 |
| V5 | SDK obsolète et flags dangereux actifs | M9 – Reverse Engineering | MSTG-CODE-5 | CWE-489 |

---

## 📸 Index des preuves visuelles (captures Drozer)

| N° | Fichier | Contenu documenté |
|---|---|---|
| 01 | `01_drozer_help.png` | Aide Drozer — liste des commandes disponibles |
| 02 | `02_drozer_agent_ON.png` | Agent Drozer actif sur l'émulateur (port 31415) |
| 03 | `03_adb_forward.png` | Configuration du forwarding TCP via ADB |
| 04 | `04_drozer_console_connect.png` | Établissement de la session console Drozer |
| 05 | `05_drozer_list_modules.png` | Inventaire des modules d'analyse chargés |
| 06 | `06_device_info.png` | Métadonnées système (Android 8.1 / API 27) |
| 07 | `07_package_list.png` | Énumération des paquets installés sur le périphérique |
| 08 | `08_package_info_permissions.png` | Bloc des 12 permissions déclarées par InsecureBankv2 |
| 09 | `09_activity_info.png` | Cinq activités exportées — toutes sans permission |
| 10 | `10_service_broadcast_provider_info.png` | Absence de services + receiver et provider exposés |
| 11 | `11_manifest_part1.png` | Manifeste Android — section en-tête et permissions |
| 12 | `12_manifest_part2.png` | Manifeste Android — déclaration du provider (suite) |
| 13 | `13_scanner_provider_finduris.png` | Confirmation d'accessibilité de l'URI `/trackerusers` |
| 14 | `14_app_provider_finduri.png` | URIs déclarées statiquement dans le code source |

---

## 🧭 Démarche méthodologique

L'audit a suivi une progression structurée en six phases :

1. **Préparation** — Déploiement de l'agent Drozer sur l'émulateur, configuration du pont ADB, ouverture de la session d'analyse
2. **Reconnaissance** — Inventaire des paquets et identification de la cible via `app.package.list`
3. **Cartographie** — Énumération de l'ensemble des composants Android (activités, services, receivers, providers) avec les modules `app.*.info`
4. **Analyse statique du manifeste** — Lecture des flags de configuration, permissions déclarées et attributs d'export via `app.package.manifest`
5. **Vérification dynamique** — Scan des URIs accessibles avec `scanner.provider.finduris` et `app.provider.finduri`
6. **Qualification des risques** — Évaluation de la faisabilité d'exploitation et de l'impact potentiel pour chaque surface identifiée

> 📁 Le rapport complet avec l'intégralité des commandes Drozer exécutées, les preuves brutes et les recommandations de remédiation détaillées est disponible dans [`rapport_final.md`](./rapport_final.md).

---

## 🔗 Ressources complémentaires

- [OWASP Mobile Security Testing Guide (MSTG)](https://owasp.org/www-project-mobile-security-testing-guide/)
- [OWASP Mobile Application Security Verification Standard (MASVS)](https://mas.owasp.org/MASVS/)
- [Documentation officielle Drozer — WithSecure](https://github.com/WithSecureLabs/drozer)
- [InsecureBankv2 — Dépôt pédagogique](https://github.com/dineshshetty/Android-InsecureBankv2)
- [Android Developer — Bonnes pratiques sécurité](https://developer.android.com/topic/security/best-practices)
