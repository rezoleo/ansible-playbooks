# TODO

## A faire

- [ ] Se connecter au compte github rézoléo service (`ghcr.io`) :
  - Stocker l'auth de manière persistante dans `/home/podman/.config/containers/auth.json` (`podman:podman`, `0600`, et non dans `/run/user` effacé au reboot), avec un token limité à `read:packages` stocké dans Vault.

## Corrections de bugs immédiats

- [ ] Remplacer/supprimer `filter_plugins/test.py` (actuellement cassé avec `NameError` sur `get_uidrange`, bloque `ruff` et `ty`).

## Sécurité & durcissement

- [ ] Changer `hermes_vault_path` par défaut (retirer `/test/hermes` et le `/` initial) et vérifier les policies Vault associées.
- [ ] Durcir le template `default/compose.yml.j2` (`no-new-privileges:true`, `cap_drop`, limites `mem_limit` / `cpus` / `pids_limit`) :
  - Avec `cap_drop: [ALL]`, garder `cap_add: [SETUID, SETGID, NET_BIND_SERVICE]` pour Apache (ou exécuter Apache directement en `33:33` sur le port `8080`).
  - Prévoir des `tmpfs` (`/tmp`, `/var/run/apache2`) si `read_only: true` est activé.
  - Vérifier la délégation cgroups v2 (`user@.service.d/delegate.conf`) pour que `mem_limit` et `cpus` soient appliqués en Podman rootless.
- [ ] Durcir SFTP contre les `chmod` clients (`ForceCommand internal-sftp -u 0027`, voire `-P setstat,fsetstat` si des clients écrasent le `mask` ACL) et envisager `0711` sur `/home/<type>/<user>`.
- [ ] Réactiver les règles firewall dans `tasks/main.yaml` (port `3000` limité à `rezoleo_reverse_proxy_address`, vérifier l'accès SFTP port `22`) et sortir le rôle `hermes` de `hosts: all` dans `playbooks/deploy-server.yml` avant merge.

## Fonctionnalités à implémenter

- [ ] Configuration de l'hôte / migration Quadlet :
  - Migrer les apps (et Traefik) de `podman-compose` vers des **Quadlets** dans `/home/podman/.config/containers/systemd/` (`podman:podman`, `UserNS=keep-id:uid=<N>,gid=<N>`, `AutoUpdate=registry` uniquement sur les tags flottants, pas sur les images épinglées `@sha256:`).
  - Pour Traefik, vérifier que le process reste mappé sur l'UID hôte `podman` pour lire `podman.sock` et `traefik.yml` (`0600`).
  - Activer `podman-auto-update.timer` (`Set up automatic app update`, `scope: user` sous `podman`) pour la mise à jour automatique des apps.
- [ ] Parse et validation de la config (modèle Pydantic comme dans `roles/postgresql/filter_plugins/`) :
  - Interdire les noms réservés (`rezoleo`, `root`, `ansible`, `podman`, `traefik`, `nobody`, `www-data`, `sshd`, etc.) pour éviter de verrouiller un compte système en chroot SFTP.
  - Valider le format des usernames, des `type` autorisés (`association`, `etudiant`), des slugs `app.name`, l'unicité globale des `app.name` entre utilisateurs, et les champs de `properties` (`extra="forbid"`).
- [ ] Expiration des comptes :
  - Créer le filtre `get_expiration_date` (dans `filter_plugins/`) ou calculer la date d'expiration en Jinja à partir de `user.value.year` (renvoyer `-1` pour `year: 0`, et non `0` qui expire le compte en 1970).
  - Décommenter `expires:` dans `ansible.builtin.user` (en utilisant `user.value.year` et non `user.year`).
  - Note : `expires:` coupe uniquement l'accès SFTP, pas les conteneurs (`podman`) ni le compte MySQL.

## Qualité & nettoyage

- [ ] Ajouter un `README.md` au rôle `hermes`.
