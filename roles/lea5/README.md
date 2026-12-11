# Lea5

Deploys [lea5](https://github.com/rezoleo/lea5) (https://lea5.rezoleo.fr): installs Ruby via rbenv, does the checkout in `/opt/lea5`, puts the secrets in `/etc/lea5/env` from vault, and installs `lea5.service` that is included in the repository.

## Vault secrets

- In `services/lea5/production`: all the production variables.
- In `databases/lea5@pg.rezoleo.fr`: `password`, created by the postgresql role.

`DATABASE_URL` is built by the role. After changing a secret, don't forget to run the playbook again.
