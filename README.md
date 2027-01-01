# Process Inspector

Inspecteur de processus Windows, écrit en Rust.

Liste les processus en temps réel, inspecte leurs détails (identité, mémoire, modules DLL, environnement, services, réseau) et copie un rapport complet.

## Fonctionnalités

- Liste des processus avec recherche (nom, PID, chemin), tri (nom, PID, CPU, mémoire, écoute) et filtre « réseau uniquement ».
- Panneau de détail : identité, mémoire et ressources, modules chargés, variables d'environnement, services hébergés, ports en écoute et connexions actives (DNS inverse inclus).
- Actions : terminer un processus (avec confirmation), copier le rapport, ouvrir le dossier de l'exécutable.
- Pause de la collecte, thème clair / sombre au design warm monochrome.
- Collecte Win32 et `sysinfo` : tables TCP/UDP, ToolHelp pour les modules, requêtes de version de fichier.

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

L'interface se rafraîchit toutes les 200 ms. Les droits administrateur donnent accès aux processus protégés.

## Structure

| Fichier | Rôle |
| --- | --- |
| `src/main.rs` | Bootstrap GPUI Kit |
| `src/app.rs` | Interface (liste, recherche, détail, actions) |
| `src/collect.rs` | Worker de collecte Win32 / `sysinfo` |
| `src/detail.rs` | Modules, threads, mémoire d'un processus |
| `src/dns.rs` | Résolution DNS inverse |
| `src/ports.rs` | Base de ports connus |
| `src/report.rs` | Construction du rapport |
| `src/model.rs` | Modèles de données |
| `src/theme.rs` | Thème clair / sombre |
| `build.rs`, `assets/` | Icône embarquée |

## Licence

Voir le dépôt. Version actuelle : **0.1.0**.
