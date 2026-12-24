# Hermes

## Prérequis

- avoir cloné l'inventaire à coté de ce repo
- être connecté à vault

## Organisation du rôle

### Configuration de l'hôte

Un premier fichier (`config.yaml`) prépare l'host :

- installation des dépendances (pour le moment `acl`)
- création du groupe des utilisateurs (via une variable)
- restriction des permissions du groupe des utilisateurs (un accès SFTP chrooté dans leur dossier personnel, sans shell ni transfert de port)

Pour podman (toujours dans le même fichier) :

- activation du `podman.socket` pour que traefik puisse lire les `labels` des containers
- activation du timer `podman-auto-update.timer` pour avoir des majs auto des *quadlets*

Et enfin l'installation de Traefik, qui tourne en version v3 `docker.io/library/traefik:v3` avec `AutoUpdate=registry` (mise à jour auto) et écoute sur le port `3000` (redirigé vers le port `80` du conteneur) et expose le port `8080` si le dashboard est activé (cf les defaults).

### Comptes utilisateurs et applications

Pour chaque utilisateur déclaré dans `hermes_users_config`, le rôle lit le mot de passe dans Vault à `<hermes_vault_path>/<hermes_vault_passwords>/<user>`. S'il n'existe pas encore, un mot de passe aléatoire de 32 caractères est généré et enregistré dans Vault. Le compte Linux est créé avec `/usr/sbin/nologin` et un dossier personnel `/home/<type>/<user>` appartenant à `root:root` (`0755`, imposé par le chroot SFTP). Le sous-dossier `writeable/` (`<user>:podman`, `2750`) est le seul endroit où l'utilisateur peut écrire.

Le mot de passe Linux n'est appliqué qu'à la création du compte (`update_password: on_create`).

Pour chaque application déclarée, le rôle crée `/home/podman/<type>/<user>/<app.name>/` et y dépose un `compose.yml` :

- Avec `custom_compose: false`, il génère le compose PHP-Apache par défaut (le même mais à jour)
- Avec `custom_compose: true`, il copie un `compose.yml` existant depuis `roles/hermes/files/<user>/<app.name>/compose.yml` si `public_compose` est vrai, ou depuis `<hermes_custom_compose_dir>/<user>/<app.name>/compose.yml` sinon.
- Quand `stateless` vaut `false`, le dossier `/home/<type>/<user>/writeable/<app.name>` est créé avec des ACL par défaut donnant `rwx` à l'utilisateur et à `podman`.
- Quand `needs_env` vaut `true`, un fichier vide `writeable/<app.name>.env` (`0640`) est créé sans écraser l'existant, puis lié en `.env` dans le dossier compose de l'application.

## Variables

### Variables attendues

| Variable | Description |
| --- | --- |
| `hermes_users_config` | Dictionnaire des utilisateurs et de leurs applications (voir l'exemple ci-dessous). |
| `rezoleo_reverse_proxy_address` | Adresse IP autorisée à joindre Traefik sur le port `3000`. |
| `rezoleo_inventory_folder_path` | Chemin de l'inventaire, utilisé par défaut pour calculer `hermes_custom_compose_dir`. |

### Variables par défaut

Définies dans [defaults/main.yaml](./defaults/main.yaml) :

| Variable | Défaut | Description |
| --- | --- | --- |
| `hermes_vault_path` | `"/test/hermes"` | Chemin racine dans Vault. |
| `hermes_vault_passwords` | `"entities"` | Sous-chemin Vault où sont stockés les mots de passe utilisateurs. |
| `hermes_traefik_debug` | `false` | Active le mode debug de Traefik. |
| `hermes_traefik_dashboard` | `false` | Active le dashboard Traefik et ouvre le port `8080`. |
| `hermes_traefik_insecure` | `false` | Désactive l'authentification sur l'API/dashboard Traefik. |
| `hermes_php_image_version` | `8.4` | Version PHP utilisée par le template par défaut. |
| `hermes_users_group` | `"entities"` | Groupe pour les comptes |

## Exemple de configuration

```yaml
hermes_users_config:
  mon_asso:
    type: association
    apps:
      - name: site-asso
        properties:
          stateless: false
          custom_compose: false
          php: "8.4"
          needs_env: true
  rezoleo_user:
    type: association
    apps:
      - name: whoami
        properties:
          stateless: true
          custom_compose: true
          public_compose: true
```

Champs de `properties` pour une application :

| Champ | Obligatoire | Description |
| --- | --- | --- |
| `stateless` | oui | Si `false`, crée le dossier `writeable/<app.name>` avec les ACL pour `podman`. |
| `custom_compose` | oui | Si `false`, utilise le template PHP-Apache. Si `true`, copie un `compose.yml` dédié. |
| `public_compose` | non | Défaut `false`. Cherche le `compose.yml` dans `files/` du rôle plutôt que dans `hermes_custom_compose_dir`. |
| `php` | non | Surcharge `hermes_php_image_version` pour une application utilisant le template par défaut. |
| `needs_env` | non | Défaut `false`. Crée `writeable/<app.name>.env` et le lie en `.env` côté compose. |
