# TODO

## Corrections de bugs immédiats

- [ ] Revoir les permissions du dossier de données (`owner: podman`, `group: podman`, `mode: "0755"` empêche l'utilisateur `{{ user.key }}` d'écrire son code) :
  - Installer le paquet `acl` dans `config.yaml` et appliquer des ACL (+ `default: true` pour l'héritage des fichiers déposés via SFTP).
  - Prendre en compte le mapping subuid de Podman rootless (`www-data` UID 33 -> UID hôte `165568` d'après `roles/podman`) pour qu'Apache puisse lire/écrire dans le dossier.
  - Resserrer les permissions de `writeable` (`0750` ou `0710`) pour limiter la visibilité entre utilisateurs.
- [ ] Remplacer/supprimer `filter_plugins/test.py` (actuellement cassé avec `NameError` sur `get_uidrange`, bloque `ruff` et `ty`).

## Sécurité & durcissement

- [ ] Passer `hermes_traefik_debug`, `hermes_traefik_dashboard` et `hermes_traefik_insecure` à `false` par défaut dans `defaults/main.yaml`, et ne pas exposer le port `8080` sur `0.0.0.0` par défaut.
- [ ] Changer `hermes_vault_path` par défaut (retirer `/test/hermes` et le `/` initial).
- [ ] Durcir le template `default/compose.yml.j2` (ajouter `no-new-privileges:true`, `cap_drop`, limites `mem_limit` / `cpus` / `pids_limit`).
- [ ] Réactiver les règles firewall dans `tasks/main.yaml` et sortir le rôle `hermes` de `hosts: all` dans `playbooks/deploy-server.yml` avant merge.

## Fonctionnalités à implémenter

- [ ] Configuration de l'hôte :
  - Implémenter la mise à jour automatique des apps (`Set up automatic app update`) : migrer vers Quadlet pour utiliser `podman-auto-update.timer` + label `io.containers.autoupdate=registry`, ou ajouter un timer systemd dédié exécutant `podman-compose pull && podman-compose up -d`.
- [ ] Parse et validation de la config (modèle Pydantic comme dans `roles/postgresql/filter_plugins/`) :
  - Interdire les noms réservés (`rezoleo`, `root`, `ansible`, `podman`, `traefik`, `nobody`, `www-data`, etc.).
  - Valider le format des usernames, des `type` autorisés (`association`, `etudiant`), des slugs `app.name`, l'unicité globale des `app.name` entre utilisateurs, et les champs de `properties` (`extra="forbid"`).
- [ ] Expiration des comptes :
  - Créer le filtre `get_expiration_date` (dans `filter_plugins/`) ou calculer la date d'expiration en Jinja à partir de `user.value.year` (renvoyer `-1` pour `year: 0`, et non `0` qui expire le compte en 1970).
  - Décommenter `expires:` dans `ansible.builtin.user` (en utilisant `user.value.year` et non `user.year`).
- [ ] Provisionnement des bases de données (`database: mysql`) :
  - Ajouter une tâche (ou `create_database.yaml`) déclenchée quand `(app.properties.database | default('')) == 'mysql'`.
  - Utiliser `community.mysql` (`mysql_db`, `mysql_user`) avec mot de passe généré/stocké dans Vault, hôte restreint à Hermes, et variables de connexion MySQL dans `defaults/main.yaml`.
- [ ] Gestion des `.env` pour les apps stateless/custom (ex. `eclosion.env`) :
  - Stocker le `.env` dans un emplacement dédié accessible à l'utilisateur dans son chroot `writeable` (jamais exposer `compose.yml` en écriture).
- [ ] Finaliser les quotas disque :
  - Vérifier le système de fichiers cible (`/home` en XFS avec `uquota`/`pquota` vs ext4 avec `quota`/`setquota`).

## Qualité & nettoyage

- [ ] Éviter la double lecture Vault par utilisateur dans `create_user.yaml` (conserver la valeur dès le premier `vault_kv2_get` ou regrouper en boucle comme `roles/postgresql`).
- [ ] Ne pas dépendre implicitement de la variable de play `podman_user_uid` (la récupérer via `ansible.builtin.getent` si non définie).
- [ ] Décider de la gestion du cycle de vie lors du retrait d'un utilisateur ou d'une app de `hermes_users_config`.
- [ ] Ajouter un `README.md` au rôle `hermes`.
