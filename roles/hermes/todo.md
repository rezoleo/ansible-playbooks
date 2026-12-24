# TODO

## Feature à implémenter

- [ ] Se connecter au compte github rézoléo service (`ghcr.io`)
- [ ] Valider la config (cf [le todo dédié aux filtres](./filter_plugins/todo.md))
- [ ] Durcir le template `default/compose.yml.j2`
  - [ ] Rajouter (`no-new-privileges:true`, `cap_drop`, limites `mem_limit` / `cpus` / `pids_limit`)
  - [ ] Modifier l'image pour qu'Apache écoute sur le port 8080 (containeur rootless)
- [ ] Gestion des bases de données
- [ ] Gérer les expirations des comptes
  - Désactiver un compte ne supprime pas le containeur, ni la bdd

## Avant le vrai déploiement

- [ ] Changer `hermes_vault_path` en autre chose (hosts/hermes/privileged ?) et `hermes_vault_passwords` en users
- [ ] Réactiver les règles firewall dans `tasks/main.yaml`
- [ ] Décommenter `expires:` dans `ansible.builtin.user`.

## Migration vers des Quadlet

C'est plus simple de passer par là pour la gestion des mises à jours (il suffit de rajouter une ligne dans la config).

Mais ça rend la gestion manuelle plus complexe (par contre avec ansible c'est plus simple).
