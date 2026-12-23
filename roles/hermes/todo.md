# TODO

## TODO pour finaliser le nouveau rôle `roles/hermes`

### Corrections de bugs immédiats

- [ ] Revoir les permissions du dossier de données (`owner: podman`, `group: podman`, `mode: "0755"` empêche l'utilisateur `{{ user.key }}` d'écrire son code ; passer par exemple en `owner: "{{ user.key }}"`, `group: podman`, `mode: "0775"` ou ACL).
- [ ] Parse la config

### Fonctionnalités à implémenter

- [ ] Configuration de l'hôte :
  - Décommenter la dépendance au rôle `podman` dans `meta/main.yml`.
  - Décommenter l'inclusion de `config.yaml` dans `tasks/main.yaml`.
  - Implémenter la création du réseau Podman `proxy`.
  - Remplir [files/traefik/compose.yml](file:///home/thomas/Documents/Code/ansible-playbooks/roles/hermes/files/traefik/compose.yml) et déployer/démarrer Traefik.
  - Implémenter la mise à jour automatique des apps (`Set up automatic app update`, ex. via `podman auto-update` / timer systemd).

- [ ] Expiration des comptes :
  - Créer le filtre `get_expiration_date` (dans `filter_plugins/`) ou calculer la date d'expiration directement en Jinja à partir de `user.value.year` (avec `0` = pas d'expiration).
  - Décommenter `expires:` dans `ansible.builtin.user` (en utilisant `user.value.year` et non `user.year`).
- [ ] Provisionnement des bases de données (`database: mysql`) :
  - Ajouter une tâche (ou un fichier `create_database.yaml`) déclenchée quand `app.properties.database` est défini.
  - Utiliser la collection `community.mysql` (`mysql_db`, `mysql_user`) avec génération/stockage du mot de passe BDD dans Vault (comme pour les comptes utilisateurs).
