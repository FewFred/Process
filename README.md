# Process Inspector

Inspecteur de processus Windows, écrit en Rust.

Liste les processus en temps réel, inspecte leurs détails (identité, mémoire, modules DLL, environnement, services, réseau) et copie un rapport complet.

## Fonctionnalités

- Liste des processus avec recherche (nom, PID, chemin, ligne de commande), tri (nom, PID, CPU, mémoire, écoute), filtres (tous, réseau, écoute, connexions, refusés) et seuils CPU / mémoire. 
- Panneau de détail : identité (avec SHA-256 et signature Authenticode), mémoire et ressources, historique CPU, modules chargés, variables d'environnement, services hébergés, ports en écoute et connexions actives (DNS inverse inclus, agrégation par destination).
- Actions : terminer (avec confirmation), suspendre/reprendre, changer la priorité, limiter l'affinité CPU, démarrer/arrêter/mettre en pause les services, copier le rapport, exporter `.txt` ou `.json`, ouvrir le dossier de l'exécutable.
- Pause de la collecte, thème clair / sombre au design warm monochrome, préférences persistées dans `%APPDATA%\ProcessInspector\settings.txt` (taille et position de fenêtre incluses) (thème, tri, filtre, intervalle de rafraîchissement).
- Vue Services : tous les services (y compris arrêtés) avec démarrage/arrêt, hébergeant et recherche.
- Filtres réseau fins : port, IP distante et état de socket, combinables avec les seuils CPU/mémoire.
- « Terminer l'arbre » : tue les descendants puis le processus, avec confirmation. Historique CPU, mémoire et delta disque sur les 20 derniers relevés.
- Signataire Authenticode affiché quand la signature est valide. Export CSV du snapshot (`snapshot.csv`).
- Raccourcis : flèches, `1`-`7` vues rapides, `P` pause, focus immédiat sur la liste. Persistance étendue : PID épinglés, dernière sélection, taille de fenêtre.
- Collecte Win32 et `sysinfo` : tables TCP/UDP, ToolHelp pour les modules, requêtes de version de fichier, configuration des services.

## Prérequis

- Windows 10 ou supérieur.
- Chaîne d'outils Rust (édition 2021).

## Compilation

```powershell
cargo build --release
```

Le binaire se trouve dans `target/release/process-inspector.exe` (icône embarquée via `build.rs`).

## Utilisation

```powershell
target\release\process-inspector.exe
```

L'interface se rafraîchit toutes les 200 ms (modifiable dans `settings.txt`). Les droits administrateur donnent accès aux processus protégés et aux actions sur les services.

## Structure

| Fichier | Rôle |
| --- | --- |
| `src/main.rs` | Bootstrap GPUI Kit |
| `src/app.rs` | Interface (liste, recherche, détail, actions) |
| `src/collect.rs` | Worker de collecte Win32 / `sysinfo` |
| `src/control.rs` | Actions : suspension, priorité, affinité, services |
| `src/detail.rs` | Modules, threads, mémoire d'un processus |
| `src/dns.rs` | Résolution DNS inverse |
| `src/export.rs` | Export du rapport `.txt` / `.json` |
| `src/ports.rs` | Base de ports connus |
| `src/report.rs` | Construction du rapport |
| `src/sha256.rs` | Empreinte SHA-256 (sans dépendance) |
| `src/signature.rs` | Vérification Authenticode |
| `src/model.rs` | Modèles de données |
| `src/settings.rs` | Préférences persistées |
| `src/theme.rs` | Thème clair / sombre |
| `build.rs`, `assets/` | Icône embarquée |

## Licence

MIT. Voir le fichier `LICENSE`. Version actuelle : **0.6.5**.
