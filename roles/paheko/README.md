# Paheko

## Description

[Paheko](https://paheko.cloud/) est une solution complète pour la gestion associative, il permet notamment de gérer la trésorerie.

## Documentation

- [Installation de Paheko](https://code.kd2.org/paheko/Installation)
- [Configuration SSO / OIDC de Paheko](https://code.kd2.org/paheko/wiki?name=Configuration+SSO+et+LDAP)

## SSO (Zitadel) et secrets Vault

Les identifiants OIDC (`sso_id` et `sso_secret`) sont récupérés depuis Vault dans `services/paheko/privileged`.

Dans Zitadel, il faut s'assurer que les mails et les groupes soient renvoyés ainsi que :

- *Redirect URI*: `https://paheko.rezoleo.fr/admin/login.php?oidc`
- *Groupes admin* : `admin` (les autres personnes seront dans `Membres actifs`, sans permissions).

Côté Paheko, l'identifiant de connexion (*Configuration → Membres → Préférences*) doit rester configuré sur **Adresse e-mail** (sans doublons d'e-mail entre fiches) pour que `Users::getFromLogin()` retrouve les comptes existants.
